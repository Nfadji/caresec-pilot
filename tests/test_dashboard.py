import json
from pathlib import Path
import tempfile
import unittest
from dashboard.__main__ import runs, run_results, read_object

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.run=self.root/'reports/ledger/experiments/example'
        self.run.mkdir(parents=True)
        (self.run/'run.json').write_text(json.dumps({'protocol':'test','observations':[
            {'variant_id':'CASE_01_C','eligible':False,'variant_status':'awaiting_verified_disagreement'}]}))
    def tearDown(self): self.temp.cleanup()
    def test_projection_excludes_unlisted_fields_and_keeps_unavailable(self):
        folder=self.run/'results/reports/controller';folder.mkdir(parents=True)
        (folder/'CASE_01_A.json').write_text(json.dumps({'variant_id':'CASE_01_A','case_id':'CASE_01',
            'action':'ESCALATE','private_label':'MUST NOT BE SERVED',
            'decision':{'verify_calls':2,'reassessment_calls':2,'final_evidence_gaps':['scanner_conflict']}}))
        r=run_results(self.root,'reports/ledger/experiments/example')
        self.assertEqual(r['records'][0]['reassess'],2)
        self.assertFalse(r['run']['observations'][0]['eligible'])
        self.assertNotIn('MUST NOT BE SERVED',json.dumps(r))
    def test_arbitrary_path_blocked(self):
        with self.assertRaises(ValueError):run_results(self.root,'../../truth_private')
        outside=self.root/'secret.json';outside.write_text('{}')
        with self.assertRaises(ValueError):read_object(outside,self.run)
    def test_malformed_run_skipped(self):
        (self.run/'run.json').write_text('invalid json')
        self.assertEqual(runs(self.root),{})
    def test_completion_and_failure(self):
        key='reports/ledger/experiments/example'
        self.assertEqual(runs(self.root)[key]['status'],'Incomplete')
        (self.run/'completed.json').write_text('{}')
        self.assertEqual(runs(self.root)[key]['status'],'Completed')
        (self.run/'failure.json').write_text('{}')
        self.assertEqual(runs(self.root)[key]['status'],'Interrupted')

if __name__=='__main__':unittest.main()
