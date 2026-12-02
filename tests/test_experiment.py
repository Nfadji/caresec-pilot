"""Check baseline separation, provenance masking and source binding without API calls."""
import copy
import hashlib
import json
import pytest
from agent import experiment


def evidence():
    return {'case_id': 'CASE_01', 'variant_id': 'CASE_01_A', 'cwe': 'CWE-22',
        'file': 'cases/CASE_01.java', 'source_hash': 'b'*64,
        'semgrep': {'status': 'finding', 'version': '1', 'rule_id': 'path'},
        'codeql': {'status': 'finding', 'version': '2', 'rule_id': 'path'},
        'code_slice': '1: class A {}', 'source_available': True}


def test_provenance_is_removed_recursively_but_findings_are_preserved():
    scanner = {'status': 'finding', 'version': '1', 'matched_lines': '1-3',
        'findings': [{'rule_id': 'path', 'message': 'Finding', 'provenance': {'version': '1'}}]}
    stripped = experiment.strip_provenance(scanner)
    assert stripped == {'status': 'finding', 'findings': [{'message': 'Finding'}]}
    assert scanner['version'] == '1'


def test_execution_separates_baselines_and_skips_unavailable_conditions(tmp_path, monkeypatch):
    from controller import decide
    from scanners import verify_hooks
    monkeypatch.setattr(verify_hooks, 'REPO_ROOT', tmp_path)
    (tmp_path/'cases').mkdir()
    data = b'class A {}\n'
    (tmp_path/'cases/CASE_01.java').write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    sources = {'CASE_01': {'raw_sha256': digest, 'manifest_sha256': digest, 'manifest_match': 'exact'}}
    plan = []
    for cond in 'ABC':
        rec = evidence()
        rec['variant_id'] = f'CASE_01_{cond}'
        if cond == 'B':
            rec['semgrep'] = rec['codeql'] = {}
        plan.append({'variant_id': rec['variant_id'], 'condition': cond,
            'eligible': cond != 'C', 'variant_status': 'ready' if cond != 'C' else 'awaiting_verified_disagreement',
            'evidence': rec})
    original = copy.deepcopy(plan)
    calls, controller_inputs = [], []
    def model_call(rec):
        calls.append(copy.deepcopy(rec))
        return {'verdict': 'INSUFFICIENT_EVIDENCE', 'reasoning': 'Mock',
                'u_m_level': 'LOW', 'uncertainty_reason': 'Mock'}
    def controller(rec, assessment):
        controller_inputs.append(copy.deepcopy(rec))
        return {'action': 'ESCALATE', 'decision': {'verify_calls': 0}}
    monkeypatch.setattr(decide, 'run_controller', controller)
    out = tmp_path/'new_experiment'
    experiment.execute(plan, sources, out, model_call=model_call)
    assert len(calls) == 3  # B1 once + two eligible B2 calls
    assert calls[0]['semgrep'] == calls[0]['codeql'] == {}
    assert 'action' not in calls[0]
    assert calls[1]['semgrep']['status'] == 'finding'
    assert calls[2]['semgrep'] == {}
    assert len({c['code_slice'] for c in calls + controller_inputs}) == 1
    assert not (out/'reports/agent/CASE_01_C_assessment.json').exists()
    assert len(list((out/'reports/agent_b1').glob('*.json'))) == 2
    assert plan == original
    with pytest.raises(FileExistsError):
        experiment.execute(plan, sources, out, model_call=model_call)
    assert len(calls) == 3


def test_source_change_stops_before_model_calls(tmp_path, monkeypatch):
    from scanners import verify_hooks
    monkeypatch.setattr(verify_hooks, 'REPO_ROOT', tmp_path)
    (tmp_path/'cases').mkdir()
    (tmp_path/'cases/CASE_01.java').write_bytes(b'changed\n')
    rec = evidence()
    plan = [{'eligible': True, 'variant_id': rec['variant_id'], 'evidence': rec}]
    sources = {'CASE_01': {'raw_sha256': 'b'*64, 'manifest_sha256': 'b'*64, 'manifest_match': 'exact'}}
    def no_call(rec):
        raise AssertionError('No model call is permitted after a source change')
    with pytest.raises(ValueError, match='source changed'):
        experiment.execute(plan, sources, tmp_path/'run', model_call=no_call)


def test_prepare_binds_source_to_manifest_and_scan(tmp_path, monkeypatch):
    from controller import decide
    from scanners import verify_hooks
    monkeypatch.setattr(decide, 'REPO_ROOT', tmp_path)
    monkeypatch.setattr(verify_hooks, 'REPO_ROOT', tmp_path)
    (tmp_path/'cases').mkdir()
    (tmp_path/'manifests').mkdir()
    lf = b'class A {\n}\n'
    raw = lf.replace(b'\n', b'\r\n')
    path = tmp_path/'cases/CASE_01.java'
    path.write_bytes(raw)
    digest = hashlib.sha256(lf).hexdigest()
    (tmp_path/'manifests/case_manifest_public.csv').write_text(
        f'case_id,CWE,file_hash\nCASE_01,CWE-22,{digest}\n', encoding='utf-8')
    def load(vid):
        rec = evidence()
        rec.update(variant_id=vid, source_hash=digest)
        if vid.endswith('_B'):
            rec.update(semgrep=None, codeql=None)
        if vid.endswith('_C'):
            rec['variant_status'] = 'awaiting_verified_disagreement'
        return rec
    monkeypatch.setattr(decide, 'load_record', load)
    plan, sources = experiment.prepare(['CASE_01'])
    assert len(plan) == 4
    assert sum(p['eligible'] for p in plan) == 3
    assert sources['CASE_01']['manifest_match'] == 'crlf_normalized'
    assert plan[1]['evidence']['semgrep'] == {}
    assert 'version' not in plan[3]['evidence']['semgrep']
    path.write_bytes(b'class Changed {}\n')
    with pytest.raises(ValueError, match='source differs from public manifest'):
        experiment.prepare(['CASE_01'])


def test_summary_reports_selected_scope_without_default_results(tmp_path, capsys):
    from reports.experiment_summary import main
    metadata = {'protocol': 'full-source-starter-v1', 'model': 'test-model',
        'cases': [{'case_id': 'CASE_01', 'cwe': 'CWE-22'}],
        'observations': [{'eligible': True}, {'eligible': True}, {'eligible': False}, {'eligible': True}],
        'semgrep_available': False}
    (tmp_path/'run.json').write_text(json.dumps(metadata))
    folder = tmp_path/'results/reports/agent_b1'
    folder.mkdir(parents=True)
    (folder/'CASE_01_A_assessment.json').write_text(json.dumps({'verdict':'VULNERABLE'}))
    assert main(['--run', str(tmp_path), '--truth', str(tmp_path/'not-present.json')]) == 0
    text = capsys.readouterr().out
    assert 'Records: 4 (1 base cases x 4 conditions)' in text
    assert '1 unavailable observations' in text
    assert 'no automatic model reassessment' in text
    assert not (tmp_path/'evaluation').exists()
