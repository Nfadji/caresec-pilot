"""Plan or run isolated B1/B2/B3 experiments; no private labels are read."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from datetime import datetime, timezone

SCANNERS = ('semgrep', 'codeql')
PROVENANCE_FIELDS = frozenset(('source', 'source_url', 'provenance', 'tool_version',
    'version', 'rule_id', 'matched_lines', 'build_mode', 'suite'))


def strip_provenance(value):
    if isinstance(value, dict):
        return {k: strip_provenance(v) for k, v in value.items() if k not in PROVENANCE_FIELDS}
    if isinstance(value, list):
        return [strip_provenance(v) for v in value]
    return value


def prepare(case_ids):
    from controller import decide
    from scanners.run import load_manifest, compute_sha256, verify_hash
    from scanners.verify_hooks import _case_path
    manifest = {r['case_id']: r for r in load_manifest(decide.REPO_ROOT)}
    plan, sources = [], {}
    for cid in case_ids:
        if cid not in manifest:
            raise ValueError(f'Unknown public case: {cid}')
        source = _case_path(cid)
        data = source.read_bytes()
        raw_hash = compute_sha256(source)
        manifest_match = verify_hash(raw_hash, manifest[cid]['file_hash'], data)
        if manifest_match == 'mismatch':
            raise ValueError(f'{cid}: source differs from public manifest; stopped before model calls')
        base = decide.load_record(f'{cid}_A')
        if verify_hash(raw_hash, base['source_hash'], data) == 'mismatch':
            raise ValueError(f'{cid}: source differs from stored scan; stopped before model calls')
        # Entire source, identical for all methods. Metadata is retained only from the public inputs.
        code = '\n'.join(f'{i}: {line}' for i, line in enumerate(data.decode('utf-8').splitlines(), 1))
        sources[cid] = {'raw_sha256': raw_hash,
            'lf_sha256': hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest(),
            'ledger_sha256': base['source_hash'], 'manifest_sha256': manifest[cid]['file_hash'],
            'manifest_match': manifest_match}
        for cond in 'ABCD':
            rec = copy.deepcopy(decide.load_record(f'{cid}_{cond}'))
            for name in SCANNERS:
                rec[name] = rec.get(name) or {}
            if cond == 'D':
                for name in SCANNERS:
                    rec[name] = strip_provenance(rec[name])
                rec['removed_provenance_fields'] = sorted(PROVENANCE_FIELDS)
            rec['source_available'] = True
            rec['code_slice'] = code
            status = rec.get('variant_status', 'ready')
            plan.append({'variant_id': rec['variant_id'], 'condition': cond,
                         'eligible': status == 'ready', 'variant_status': status, 'evidence': rec})
    return plan, sources


def assessment(evidence, integrity, response):
    from agent.evaluate import validate_evidence, estimate_evidence_uncertainty, estimate_model_uncertainty
    validation = validate_evidence(evidence)
    return {'case_id': evidence['case_id'], 'variant_id': evidence['variant_id'], 'cwe': evidence['cwe'],
        'integrity': integrity, 'evidence_validation': validation,
        'u_e': estimate_evidence_uncertainty(validation), 'u_m': estimate_model_uncertainty(response),
        'verdict': response['verdict'], 'assessment_status': 'MODEL_ASSESSED', 'model_assessment': response}


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(value, indent=2) + '\n')


def execute(plan, sources, out, model_call=None, reassess=False):
    from agent.evaluate import assess_with_gemini
    from controller.decide import run_controller
    model_call = model_call or assess_with_gemini
    out.mkdir(parents=True, exist_ok=False)
    b1_by_case = {}
    for item in plan:
        if not item['eligible']:
            print(f"SKIP {item['variant_id']}: {item['variant_status']}")
            continue
        rec = copy.deepcopy(item['evidence'])
        cid, vid = rec['case_id'], rec['variant_id']
        source = sources[cid]
        integrity = {'status': 'MATCH', 'manifest_sha256': source['manifest_sha256'],
                     'hash_match': source['manifest_match'],
                     'actual_sha256': source['raw_sha256'], 'checked_at_utc': datetime.now(timezone.utc).isoformat()}
        from scanners.verify_hooks import _case_path
        from scanners.run import compute_sha256
        if compute_sha256(_case_path(cid)) != source['raw_sha256']:
            raise ValueError(f'{cid}: source changed after planning; experiment stopped')
        # This record is an experiment input snapshot, not a replacement frozen-schema ledger.
        write_json(out / 'inputs' / f'{vid}.json', rec)
        if cid not in b1_by_case:
            alone = {key: rec.get(key) for key in ('case_id', 'cwe', 'claim', 'file', 'line_range', 'source_hash', 'code_slice')}
            alone.update(variant_id=f'{cid}_B1', semgrep={}, codeql={})
            b1_by_case[cid] = model_call(alone)
            write_json(out / 'inputs_b1' / f'{cid}.json', alone)
        b1_input = dict(rec, semgrep={}, codeql={})
        b1 = assessment(b1_input, integrity, copy.deepcopy(b1_by_case[cid]))
        write_json(out / 'reports' / 'agent_b1' / f'{vid}_assessment.json', b1)
        b2 = assessment(rec, integrity, model_call(rec))
        write_json(out / 'reports' / 'agent' / f'{vid}_assessment.json', b2)
        if reassess:
            reassessment_number = 0
            def reassess_model(updated):
                nonlocal reassessment_number
                reassessment_number += 1
                if compute_sha256(_case_path(cid)) != source['raw_sha256']:
                    raise ValueError(f'{cid}: source changed; reassessment stopped')
                write_json(out / 'reassessment_inputs' / f'{vid}_step{reassessment_number}.json', updated)
                fresh = assessment(updated, integrity, model_call(updated))
                write_json(out / 'reports' / 'reassessments' / f'{vid}_step{reassessment_number}.json', fresh)
                return fresh
            b3 = run_controller(rec, b2, reassess_fn=reassess_model)
        else:
            b3 = run_controller(rec, b2)
        write_json(out / 'reports' / 'controller' / f'{vid}.json', b3)
        print(f"{vid}: B1={b1['verdict']} B2={b2['verdict']} B3={b3['action']} verify={b3['decision']['verify_calls']}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', nargs='+', required=True, help='Explicit public case IDs, e.g. CASE_01 CASE_02')
    parser.add_argument('--out', type=Path, required=True, help='New folder under reports/experiments; existing results are never replaced')
    parser.add_argument('--execute', action='store_true', help='Make model calls and save a new experiment; otherwise preview only')
    args = parser.parse_args(argv)
    from controller.decide import REPO_ROOT
    case_ids = list(dict.fromkeys(c.upper() for c in args.cases))
    out = args.out.resolve()
    allowed = (REPO_ROOT / 'reports' / 'experiments').resolve()
    if out == allowed or allowed not in out.parents:
        parser.error('--out must be a new subfolder of reports/experiments')
    if out.exists():
        parser.error('Output folder exists. Choose a new experiment name; previous results will be preserved.')
    plan, sources = prepare(case_ids)
    eligible = sum(p['eligible'] for p in plan)
    print(f'Planned {len(plan)} observations: {eligible} eligible; {len(plan)-eligible} unavailable')
    for item in plan:
        print(f"{item['variant_id']}: {item['variant_status']}")
    print(f'Maximum initial model calls: {len(case_ids) + eligible} (one B1 per case; one B2 per eligible observation)')
    print(f'Semgrep executable found: {bool(shutil.which("semgrep"))}')
    print('Protocol: same full source for all methods; B hides scanners only; D strips scanner provenance.')
    print('B1 is reused across eligible conditions for each case; these are not independent model runs.')
    print('B3: at most two hooks, with automatic model reassessment after each successful, source-bound hook.')
    print(f'Maximum additional reassessment calls: {2 * eligible}; SDK retries may add API requests.')
    if not args.execute:
        print('Preview only: no model calls or output files. Add --execute to run.')
        return 0
    if not os.getenv('GEMINI_API_KEY'):
        parser.error('GEMINI_API_KEY is not configured in this terminal')
    if not os.getenv('GEMINI_MODEL'):
        parser.error('Set GEMINI_MODEL explicitly so the run model is recorded')
    metadata = {'protocol': 'full-source-reassessment-v2', 'cases': [{'case_id': cid, 'cwe': next(p['evidence']['cwe'] for p in plan if p['evidence']['case_id'] == cid)} for cid in case_ids],
        'model': os.environ['GEMINI_MODEL'], 'temperature': 0, 'seed': None,
        'note': 'No API seed is set; temperature zero does not guarantee deterministic responses.',
        'started_at_utc': datetime.now(timezone.utc).isoformat(),
        'git_commit': subprocess.check_output(['git', '-C', str(REPO_ROOT), 'rev-parse', 'HEAD'], text=True).strip(),
        'git_status': subprocess.check_output(['git', '-C', str(REPO_ROOT), 'status', '--short'], text=True).strip(),
        'source_checks': sources, 'semgrep_available': bool(shutil.which('semgrep')),
        'observations': [{k: v for k, v in p.items() if k != 'evidence'} for p in plan],
        'b1_reused_per_case': True, 'automatic_reassessment': True, 'max_reassessment_calls_per_observation': 2}
    # Create the run manifest first so interrupted experiments remain identifiable.
    out.mkdir(parents=True, exist_ok=False)
    write_json(out / 'run.json', metadata)
    # execute expects a new folder; use its own subfolder for all outputs.
    try:
        execute(plan, sources, out / 'results', reassess=True)
    except Exception as error:
        write_json(out / 'failure.json', {'error_type': type(error).__name__, 'note': 'Run interrupted; retained outputs are partial. See terminal for error.'})
        raise
    write_json(out / 'completed.json', {'completed_at_utc': datetime.now(timezone.utc).isoformat()})
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
