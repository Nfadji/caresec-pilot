"""Local CARE-Sec experiment dashboard: python -m dashboard."""
from __future__ import annotations
import argparse
import sqlite3

from dashboard import reviews
import json
import re
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
VARIANT = re.compile(r'CASE_\d{2}_[ABCD]')


def read_object(path, root):
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
        raise ValueError('Result file is outside the selected run')
    if resolved.stat().st_size > 8_000_000:
        raise ValueError('Result file exceeds the dashboard size limit')
    data = json.loads(resolved.read_text(encoding='utf-8-sig'))
    if not isinstance(data, dict):
        raise ValueError('Expected a JSON object')
    return data


def runs(root):
    """Only discover run.json under the two known experiment locations."""
    found = {}
    for base in (root / 'reports/experiments', root / 'reports/ledger/experiments'):
        if not base.is_dir() or not base.resolve().is_relative_to(root.resolve()):
            continue
        for manifest in sorted(base.glob('*/run.json')):
            try:
                info = read_object(manifest, base)
                run = manifest.parent
                if not run.resolve().is_relative_to(base.resolve()):
                    continue
                key = run.relative_to(root).as_posix()
                completed = (run / 'completed.json').is_file()
                failed = (run / 'failure.json').is_file()
                found[key] = {'id': key, 'name': run.name,
                    'protocol': info.get('protocol', 'Unknown'),
                    'model': info.get('model', 'Not recorded'),
                    'status': 'Interrupted' if failed else ('Completed' if completed else 'Incomplete'),
                    'observations': info.get('observations', [])}
            except (ValueError, OSError):
                continue
    return found


def run_results(root, key):
    available = runs(root)
    if key not in available:
        raise ValueError('Choose a discovered experiment run')
    folder = root / key
    info = available[key]
    records = []
    warnings = []
    for path in sorted((folder / 'results/reports/controller').glob('CASE_*.json')):
        if not VARIANT.fullmatch(path.stem):
            continue
        try:
            rec = read_object(path, folder)
            if rec.get('variant_id') != path.stem:
                raise ValueError('Variant identifier does not match the filename')
            d = rec.get('decision') or {}
            # Explicit presentation fields only. Never serve raw ledger, source or truth files.
            assessments = []
            for method, sub in [('B1', 'agent_b1'), ('B2', 'agent')]:
                f = folder / 'results/reports' / sub / (path.stem + '_assessment.json')
                try:
                    a = read_object(f, folder)
                    m = a.get('model_assessment') or {}
                    assessments.append({'method': method, 'verdict': a.get('verdict'),
                        'status': a.get('assessment_status'), 'reasoning': m.get('reasoning', '')})
                except (OSError, ValueError):
                    assessments.append({'method': method, 'verdict': 'Unavailable', 'status': 'Missing or invalid output'})
            records.append({'variant': path.stem, 'case': rec.get('case_id'),
                'condition': path.stem[-1], 'cwe': rec.get('cwe'),
                'action': rec.get('action', 'Unknown'), 'conclusion': rec.get('conclusion'),
                'model_verdict': d.get('agent_verdict'), 'u_m': rec.get('u_m_level', 'UNSET'),
                'u_e': rec.get('u_e_level', 'UNSET'), 'initial_u_e': d.get('initial_u_e_level'),
                'verify': d.get('verify_calls'), 'reassess': d.get('reassessment_calls'),
                'automatic': d.get('automatic_reassessment', False),
                'reason': d.get('final_reason', ''), 'gaps': d.get('final_evidence_gaps', []),
                'trace': [{k: s.get(k) for k in ('step', 'action', 'u_m_level', 'u_e_level',
                    'reason', 'hook', 'hook_ok', 'hook_result', 'reassessment_status',
                    'reassessed_verdict')} for s in d.get('trace', []) if isinstance(s, dict)],
                'baselines': assessments})
        except (ValueError, OSError, TypeError, AttributeError) as error:
            warnings.append(path.name + ': ' + str(error))
    return {'run': info, 'records': records, 'warnings': warnings, 'reviews': reviews.history(root, key)}


def handler(root, jobs=None):
    from dashboard.jobs import Jobs
    jobs = jobs or Jobs(root)
    class Handler(BaseHTTPRequestHandler):
        def valid_host(self):
            return self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}'

        def do_POST(self):
            if (not self.valid_host() or self.headers.get('Origin') != f'http://127.0.0.1:{self.server.server_port}'
                    or self.headers.get('X-CARESEC-Token') != jobs.token):
                self.send_error(403)
                return
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0 < length <= 4096:
                    raise ValueError('Invalid request size')
                payload=json.loads(self.rfile.read(length))
                if not isinstance(payload,dict):
                    raise ValueError('Invalid request')
                if self.path == '/api/review':
                    run = payload.get('run')
                    if not isinstance(run, str):
                        raise ValueError('Choose a saved run.')
                    result = reviews.save(root, run_results(root, run), payload)
                elif self.path == '/api/plan':
                    result=jobs.plan(payload.get('cases'))
                elif self.path == '/api/start' and payload.get('confirmed') is True and isinstance(payload.get('plan'),str):
                    result=jobs.start(payload['plan'])
                else:
                    raise ValueError('Preview and explicitly confirm before starting')
                status=200
            except (ValueError, OSError, ImportError, KeyError, TypeError, sqlite3.Error) as error:
                result={'error':'Cannot prepare or start this run. Check case selection, API configuration and source integrity. If a run is active, wait; otherwise preview again.'}
                if self.path == '/api/review':
                    result = {'error': str(error) if isinstance(error, ValueError)
                              else 'Unable to save the review. Check local storage and try again.'}
                status=400
            body=json.dumps(result).encode()
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.send_header('Cache-Control','no-store')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self.valid_host():
                self.send_error(403)
                return
            parsed = urlsplit(self.path)
            try:
                if parsed.path == '/':
                    body = Path(__file__).with_name('index.html').read_bytes()
                    content_type = 'text/html; charset=utf-8'
                elif parsed.path == '/api/config':
                    body = json.dumps({'token':jobs.token,'cases':jobs.cases()}).encode()
                    content_type = 'application/json'
                elif parsed.path == '/api/job':
                    body = json.dumps(jobs.status()).encode()
                    content_type = 'application/json'
                elif parsed.path == '/api/runs':
                    body = json.dumps(list(runs(root).values())).encode()
                    content_type = 'application/json'
                elif parsed.path == '/api/results':
                    key = parse_qs(parsed.query).get('run', [''])[0]
                    body = json.dumps(run_results(root, key)).encode()
                    content_type = 'application/json'
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header('Content-Type', content_type)
                self.send_header('Cache-Control', 'no-store')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(body)
            except (ValueError, OSError, sqlite3.Error):
                self.send_error(400, 'Unable to read selected results')
        def log_message(self, *args):
            pass
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args()
    server = ThreadingHTTPServer(('127.0.0.1', args.port), handler(ROOT))
    url = f'http://127.0.0.1:{server.server_port}'
    print(f'CARE-Sec dashboard: {url}\nViewing saved results makes no model calls. New analysis requires browser confirmation. Press Ctrl+C to stop.', flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == '__main__':
    main()
