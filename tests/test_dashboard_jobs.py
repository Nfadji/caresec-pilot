import io,json,os,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from http.server import ThreadingHTTPServer
from dashboard.jobs import Jobs
from dashboard.__main__ import handler
class JobsTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
  (self.root/'manifests').mkdir();(self.root/'manifests/case_manifest_public.csv').write_text('case_id,CWE\nCASE_01,CWE-22\n')
  self.calls=[];outer=self
  def prepare(cases):return ([{'variant_id':'CASE_01_'+c,'eligible':c!='C','variant_status':'ready' if c!='C' else 'unavailable'} for c in 'ABCD'],{})
  class Process:
   def __init__(self,args,**kw):
    outer.calls.append((args,kw));f=Path(args[args.index('--out')+1]);f.mkdir(parents=True);(f/'completed.json').write_text('{}')
    self.stdout=io.StringIO('SECRET MUST NOT BE EXPOSED\nCASE_01_A: B1=VULNERABLE B2=VULNERABLE B3=PROCEED verify=0\n')
   def wait(self):return 0
  self.jobs=Jobs(self.root,prepare_fn=prepare,popen=Process)
  self.env=patch.dict(os.environ,{'GEMINI_API_KEY':'test-key','GEMINI_MODEL':'test-model'});self.env.start()
 def tearDown(self):self.env.stop();self.temp.cleanup()
 def test_preview_counts_without_launch(self):
  p=self.jobs.plan(['CASE_01']);self.assertEqual((p['initial_calls'],p['reassessment_calls'],p['maximum_calls']),(4,6,10));self.assertFalse(self.calls);self.assertNotIn('test-key',json.dumps(p))
 def test_one_time_launch_and_filtered_progress(self):
  p=self.jobs.plan(['CASE_01']);self.jobs.start(p['id'])
  for _ in range(100):
   if self.jobs.status()['status']!='Running':break
   time.sleep(.01)
  s=self.jobs.status();self.assertEqual(s['status'],'Completed');self.assertEqual(s['finished_observations'],1);self.assertNotIn('SECRET',json.dumps(s));self.assertFalse(self.calls[0][1]['shell'])
  with self.assertRaises(ValueError):self.jobs.start(p['id'])
 def test_unknown_cases_expiry_and_overlap(self):
  for c in [[],['../../private'],['CASE_99'],'CASE_01']:
   with self.assertRaises(ValueError):self.jobs.plan(c)
  p=self.jobs.plan(['CASE_01']);self.jobs.plans[p['id']]['created']-=601
  with self.assertRaises(ValueError):self.jobs.start(p['id'])
  p=self.jobs.plan(['CASE_01']);self.jobs.current={'status':'Running'}
  with self.assertRaises(ValueError):self.jobs.start(p['id'])
  self.assertFalse(self.calls)
 def test_http_requires_origin_token_and_confirmation(self):
  server=ThreadingHTTPServer(('127.0.0.1',0),handler(self.root,self.jobs));t=threading.Thread(target=server.serve_forever,daemon=True);t.start();base=f'http://127.0.0.1:{server.server_port}'
  def post(path,payload,headers):return urlopen(Request(base+path,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json',**headers}))
  try:
   with self.assertRaises(HTTPError) as c:post('/api/plan',{'cases':['CASE_01']},{})
   self.assertEqual(c.exception.code,403);headers={'Origin':base,'X-CARESEC-Token':self.jobs.token}
   plan=json.load(post('/api/plan',{'cases':['CASE_01']},headers))
   with self.assertRaises(HTTPError) as c:post('/api/start',{'plan':plan['id']},headers)
   self.assertEqual(c.exception.code,400);self.assertFalse(self.calls)
   r=json.load(post('/api/start',{'plan':plan['id'],'confirmed':True},headers));self.assertIn(r['status'],('Running','Completed'))
  finally:server.shutdown();server.server_close();t.join()
if __name__=='__main__':unittest.main()
