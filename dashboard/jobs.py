"""Confirmed local experiment jobs. No model calls occur while planning."""
import csv
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

class Jobs:
    def __init__(self, root, prepare_fn=None, popen=None):
        self.root=Path(root).resolve()
        self.prepare_fn=prepare_fn
        self.popen=popen or subprocess.Popen
        self.token=secrets.token_urlsafe(32)
        self.lock=threading.Lock()
        self.plans={}
        self.current=None

    def cases(self):
        with (self.root/'manifests/case_manifest_public.csv').open(encoding='utf-8-sig',newline='') as f:
            return [{'id':r['case_id'],'cwe':r['CWE']} for r in csv.DictReader(f)
                    if re.fullmatch(r'CASE_\d{2}',r.get('case_id',''))]

    def plan(self, selected):
        allowed={r['id'] for r in self.cases()}
        if not isinstance(selected,list) or not selected or len(selected)>20 or any(not isinstance(c,str) or c not in allowed for c in selected):
            raise ValueError('Select known public cases')
        selected=list(dict.fromkeys(selected))
        model=os.getenv('GEMINI_MODEL','').strip()
        if not os.getenv('GEMINI_API_KEY') or not model:
            raise ValueError('Restart the dashboard from a terminal with GEMINI_API_KEY and GEMINI_MODEL configured. Do not enter a key in the browser.')
        prepare=self.prepare_fn
        if prepare is None:
            from agent.experiment import prepare
        plan,_=prepare(selected)
        observations=[{'variant':p['variant_id'],'eligible':p['eligible'],
                       'status':p['variant_status']} for p in plan]
        eligible=sum(p['eligible'] for p in plan)
        key=secrets.token_urlsafe(24)
        result={'id':key,'cases':selected,'model':model,'observations':observations,
                'initial_calls':len(selected)+eligible,'reassessment_calls':2*eligible,
                'maximum_calls':len(selected)+3*eligible}
        with self.lock:
            self.plans={k:v for k,v in self.plans.items() if time.monotonic()-v['created']<600}
            self.plans[key]={'created':time.monotonic(),'public':result,'env':dict(os.environ)}
        return result

    def start(self, key):
        with self.lock:
            if self.current and self.current['status']=='Running':
                raise ValueError('An analysis is already running. Wait for it to finish.')
            plan=self.plans.pop(key,None)
            if not plan or time.monotonic()-plan['created']>=600:
                raise ValueError('Preview expired or already used. Preview again before confirming.')
            public=plan['public']
            name='browser-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(4)
            relative='reports/experiments/'+name
            out=(self.root/relative).resolve()
            if not out.is_relative_to(self.root) or out.exists():
                raise ValueError('Cannot create a new experiment folder')
            self.current={'status':'Running','run':relative,'cases':public['cases'],
                          'model':public['model'],'finished_observations':0,
                          'eligible':sum(p['eligible'] for p in public['observations']),
                          'message':'Starting analysis. Keep the dashboard terminal open.'}
            args=[sys.executable,'-u','-m','agent.experiment','--cases',*public['cases'],'--out',str(out),'--execute']
            try:
                process=self.popen(args,cwd=self.root,env=plan['env'],stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,text=True,encoding='utf-8',errors='replace',shell=False)
            except OSError:
                self.current['status']='Failed'
                self.current['message']='Could not launch Python. Check the local environment.'
                return dict(self.current)
            threading.Thread(target=self._watch,args=(process,out),daemon=True).start()
            return dict(self.current)

    def _watch(self, process, out):
        # Show only parsed progress, never raw subprocess logs or exception text.
        for line in process.stdout:
            m=re.fullmatch(r'(CASE_\d{2}_[ABCD]): B1=\w+ B2=\w+ B3=(PROCEED|ESCALATE) verify=(\d+)\s*',line)
            if m:
                with self.lock:
                    self.current['finished_observations']+=1
                    self.current['message']=m[1]+': '+m[2]+' (verification calls: '+m[3]+')'
        code=process.wait()
        with self.lock:
            completed=code==0 and (out/'completed.json').is_file()
            self.current['status']='Completed' if completed else 'Failed'
            self.current['message']='Analysis complete. Saved results are ready.' if completed else 'Analysis did not complete. Partial saved results may be available. Check API quota and configuration before a new preview.'

    def status(self):
        with self.lock:
            return dict(self.current) if self.current else {'status':'Idle'}
