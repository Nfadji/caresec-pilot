"""Summarize an isolated experiment. Only this evaluation command reads private truth."""
import argparse
import json
from pathlib import Path
from reports import summarize


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--truth', type=Path, default=summarize.DEFAULT_TRUTH)
    parser.add_argument('--write', action='store_true', help='Save new aggregate outputs; default preview only')
    args = parser.parse_args(argv)
    run = args.run.resolve()
    metadata = json.loads((run / 'run.json').read_text(encoding='utf-8'))
    rows = summarize.collect(metadata['cases'], root=run / 'results')
    truth = summarize.load_truth(args.truth, [c['case_id'] for c in metadata['cases']]) if args.truth.is_file() else None
    metrics = summarize.compute(rows, truth)
    unavailable = sum(not r['eligible'] for r in metadata['observations'])
    automatic = metadata.get('automatic_reassessment', False)
    reassessment_note = ('B3 automatically reassesses after each successful, source-bound verification hook (at most two per observation). ' if automatic else 'B3 has bounded hooks but no automatic model reassessment after those hooks. ')
    text = summarize.render(metrics)
    text += ('\n## Experiment scope and limitations\n\n'
        f"Protocol: {metadata['protocol']}. Model: {metadata['model']}.\n\n"
        f'{unavailable} unavailable observations remain missing in the table denominators; they are not model deferrals.\n\n'
        'B1 uses full source without scanners, with one response reused across eligible conditions per case. '
        'B2 and B3 start with the same full source and condition-specific scanner evidence. '
        + reassessment_note +
        'These experimental inputs differ from earlier metadata-only demonstrations.\n\n'
        f"Run completed: {(run / 'completed.json').is_file()}. "
        f"Semgrep available at start: {metadata['semgrep_available']}.\n")
    print(text)
    if args.write:
        out = run / 'evaluation'
        out.mkdir(exist_ok=False)
        (out / 'summary.md').write_text(text, encoding='utf-8')
        (out / 'metrics.json').write_text(json.dumps(metrics, indent=2)+'\n', encoding='utf-8')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
