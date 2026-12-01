"""Bounded reassessment tests. No external model or scanner is called."""
import copy
import pytest
from controller.decide import run_controller

HASH = 'a' * 64


def scanner(status='finding'):
    return {'status': status, 'version': '1.185.0', 'rule_id': 'path' if status == 'finding' else None}


def record():
    return {'case_id': 'CASE_01', 'variant_id': 'CASE_01_B', 'cwe': 'CWE-22',
        'file': 'cases/CASE_01.java', 'line_range': '1-3', 'source_hash': HASH,
        'manifest_hash_match': 'exact', 'semgrep': {}, 'codeql': {},
        'source_available': True, 'code_slice': 'original full source',
        'action': 'PENDING', 'decision_trace': ['must not reach reassessment'],
        'expected_label': 'must not reach reassessment'}


def assessment(rec, verdict='INSUFFICIENT_EVIDENCE', level='LOW'):
    return {'case_id': rec['case_id'], 'variant_id': rec['variant_id'],
        'assessment_status': 'MODEL_ASSESSED', 'verdict': verdict,
        'u_m': {'u_m_level': level}, 'u_e': {'u_e_level': 'HIGH'}}


def ok(hook, **kwargs):
    return {'ok': True, 'hook': hook, 'case_id': 'CASE_01', 'source_hash': HASH,
        'scanner_result': scanner(), 'code_slice': 'retrieved method', 'line_range': '1-3'}


def test_two_hooks_reassess_with_recovered_evidence_without_changing_b2():
    rec = record()
    original = copy.deepcopy(rec)
    b2 = assessment(rec)
    before_b2 = copy.deepcopy(b2)
    seen = []
    def reassess(visible):
        seen.append(copy.deepcopy(visible))
        assert not {'action', 'decision_trace', 'expected_label'} & visible.keys()
        return assessment(visible, 'VULNERABLE' if visible['codeql'] else 'INSUFFICIENT_EVIDENCE')
    out = run_controller(rec, b2, hook_fn=ok, reassess_fn=reassess)
    assert out['action'] == 'PROCEED' and out['conclusion'] == 'VULNERABLE'
    assert out['decision']['verify_calls'] == out['decision']['reassessment_calls'] == 2
    assert seen[0]['semgrep'] == scanner() and seen[0]['codeql'] == {}
    assert seen[1]['codeql'] == scanner()
    assert rec == original and b2 == before_b2


def test_retrieved_source_reassesses_and_resolves_insufficient_evidence():
    rec = record()
    rec.update(semgrep=scanner(), codeql=scanner(), source_available=False)
    seen = []
    def reassess(visible):
        seen.append(visible)
        return assessment(visible, 'VULNERABLE')
    out = run_controller(rec, assessment(rec), hook_fn=ok, reassess_fn=reassess)
    assert out['action'] == 'PROCEED'
    assert out['decision']['verify_calls'] == 1
    assert 'original full source' in seen[0]['code_slice'] and 'retrieved method' in seen[0]['code_slice']


def test_persistent_conflict_is_not_erased_by_model_answer():
    rec = record()
    rec.update(semgrep=scanner('no_finding'), codeql=scanner())
    def conflicting(hook, **kwargs):
        return dict(ok(hook, **kwargs), scanner_result=scanner('no_finding'))
    out = run_controller(rec, assessment(rec, 'VULNERABLE'), hook_fn=conflicting,
        reassess_fn=lambda visible: assessment(visible, 'VULNERABLE'))
    assert out['action'] == 'ESCALATE' and out['decision']['verify_calls'] == 2
    assert out['decision']['reassessment_calls'] == 2
    assert 'scanner_conflict' in out['decision']['final_evidence_gaps']


@pytest.mark.parametrize('failure', ['exception', 'invalid_level', 'wrong_variant'])
def test_invalid_or_failed_reassessment_escalates_without_stale_conclusion(failure):
    rec = record()
    def reassess(visible):
        if failure == 'exception':
            raise RuntimeError('mock API failure')
        fresh = assessment(visible, 'VULNERABLE')
        if failure == 'invalid_level':
            fresh['u_m']['u_m_level'] = 'UNSET'
        else:
            fresh['variant_id'] = 'CASE_99_A'
        return fresh
    out = run_controller(rec, assessment(rec, 'VULNERABLE'), hook_fn=ok, reassess_fn=reassess)
    assert out['action'] == 'ESCALATE' and out['conclusion'] is None
    assert out['u_m_level'] == 'UNSET'
    assert out['decision']['verify_calls'] == out['decision']['reassessment_calls'] == 1


def test_high_reassessed_model_uncertainty_stops_after_one_hook():
    rec = record()
    out = run_controller(rec, assessment(rec), hook_fn=ok,
        reassess_fn=lambda visible: assessment(visible, level='HIGH'))
    assert out['action'] == 'ESCALATE' and out['u_m_level'] == 'HIGH'
    assert out['decision']['verify_calls'] == 1


def test_failed_hooks_do_not_trigger_model_calls_or_reset_budget():
    rec = record()
    def fail(hook, **kwargs):
        return {'ok': False, 'error': 'mock scanner unavailable'}
    def no_model(visible):
        raise AssertionError('Failed hooks must not call the model')
    out = run_controller(rec, assessment(rec), hook_fn=fail, reassess_fn=no_model)
    assert out['action'] == 'ESCALATE'
    assert out['decision']['verify_calls'] == 2 and out['decision']['reassessment_calls'] == 0


def test_changed_source_blocks_model_reassessment(tmp_path, monkeypatch):
    from scanners import verify_hooks
    monkeypatch.setattr(verify_hooks, 'REPO_ROOT', tmp_path)
    (tmp_path/'cases').mkdir()
    (tmp_path/'cases/CASE_01.java').write_text('changed source')
    rec = record()
    def bad_hash(hook, **kwargs):
        return dict(ok(hook, **kwargs), source_hash='b'*64)
    def no_model(visible):
        raise AssertionError('Changed source must not reach reassessment')
    out = run_controller(rec, assessment(rec), hook_fn=bad_hash, reassess_fn=no_model)
    assert out['action'] == 'ESCALATE' and out['decision']['reassessment_calls'] == 0
    assert out['decision']['trace'][0]['reassessment_status'] == 'BLOCKED_SOURCE_INTEGRITY'


def test_missing_hook_source_binding_blocks_reassessment():
    rec = record()
    def unbound(hook, **kwargs):
        result = ok(hook, **kwargs)
        result.pop('source_hash')
        return result
    out = run_controller(rec, assessment(rec), hook_fn=unbound,
        reassess_fn=lambda _: pytest.fail('Unbound result must not reach the model'))
    assert out['action'] == 'ESCALATE' and out['decision']['reassessment_calls'] == 0


def test_no_hook_means_no_reassessment():
    rec = record()
    rec.update(semgrep=scanner(), codeql=scanner())
    out = run_controller(rec, assessment(rec, 'VULNERABLE'), hook_fn=ok,
        reassess_fn=lambda _: pytest.fail('Complete evidence needs no model update'))
    assert out['action'] == 'PROCEED'
    assert out['decision']['verify_calls'] == out['decision']['reassessment_calls'] == 0


def test_experiment_saves_reassessments_and_preserves_initial_b2(tmp_path, monkeypatch):
    import hashlib
    import json
    from agent import experiment
    from controller import decide
    from scanners import verify_hooks
    monkeypatch.setattr(verify_hooks, 'REPO_ROOT', tmp_path)
    (tmp_path/'cases').mkdir()
    data = b'class A {}\n'
    (tmp_path/'cases/CASE_01.java').write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    rec = record()
    rec['source_hash'] = digest
    def hook(name, **kwargs):
        return dict(ok(name, **kwargs), source_hash=digest)
    monkeypatch.setattr(decide, '_default_hook', lambda: hook)
    monkeypatch.setattr(decide, '_available_hooks', lambda: frozenset(('rerun_pinned_semgrep','reload_codeql_sarif')))
    seen = []
    def model(visible):
        seen.append(copy.deepcopy(visible))
        return {'verdict': 'VULNERABLE' if len(seen) in (1,4) else 'INSUFFICIENT_EVIDENCE',
            'u_m_level': 'LOW', 'reasoning': 'Mock', 'uncertainty_reason': 'Mock'}
    plan = [{'eligible': True, 'variant_id': rec['variant_id'], 'evidence': rec}]
    sources = {'CASE_01': {'raw_sha256': digest, 'manifest_sha256': digest, 'manifest_match': 'exact'}}
    out = tmp_path/'outputs'
    experiment.execute(plan, sources, out, model_call=model, reassess=True)
    assert len(seen) == 4
    b2 = json.loads((out/'reports/agent/CASE_01_B_assessment.json').read_text())
    b3 = json.loads((out/'reports/controller/CASE_01_B.json').read_text())
    assert b2['verdict'] == 'INSUFFICIENT_EVIDENCE'
    assert b3['conclusion'] == 'VULNERABLE' and b3['decision']['reassessment_calls'] == 2
    assert len(list((out/'reports/reassessments').glob('*.json'))) == 2
    assert len(list((out/'reassessment_inputs').glob('*.json'))) == 2
    assert all('expected_label' not in r and 'decision_trace' not in r for r in seen[2:])
