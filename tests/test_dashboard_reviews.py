import json
import tempfile
import unittest
from pathlib import Path

from dashboard.__main__ import run_results
from dashboard.reviews import save


class ReviewTests(unittest.TestCase):
    def test_saved_review_history_and_eligibility(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key = 'reports/experiments/example'
            run = root / key
            controller = run / 'results/reports/controller'
            controller.mkdir(parents=True)
            (run / 'run.json').write_text('{}', encoding='utf-8')
            output = controller / 'CASE_02_C.json'
            original = json.dumps({'variant_id': 'CASE_02_C', 'action': 'ESCALATE'})
            output.write_text(original, encoding='utf-8')
            payload = {'variant': 'CASE_02_C', 'disposition': 'Confirmed', 'reason': 'Reviewed source.'}
            with self.assertRaises(ValueError):
                save(root, run_results(root, key), payload)
            (run / 'completed.json').write_text('{}', encoding='utf-8')
            with self.assertRaises(ValueError):
                save(root, run_results(root, key), dict(payload, variant='CASE_02_A'))
            with self.assertRaises(ValueError):
                save(root, run_results(root, key), dict(payload, reason='  '))
            save(root, run_results(root, key), payload)
            save(root, run_results(root, key), dict(payload, disposition='Needs more evidence'))
            history = run_results(root, key)['reviews']['CASE_02_C']
            self.assertEqual([r['disposition'] for r in history], ['Confirmed', 'Needs more evidence'])
            self.assertEqual(output.read_text(encoding='utf-8'), original)
