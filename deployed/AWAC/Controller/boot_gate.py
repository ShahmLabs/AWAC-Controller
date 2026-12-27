"""Production startup guard. Read-only checks of deployed hashes and live isolation.
All configuration and receipts must reside in a SYSTEM/administrator-only state directory.
"""
import json,hashlib,subprocess,sqlite3
from pathlib import Path
from contextlib import closing
from topology_gate import validate
from runtime_preparation import digest
from update_transaction import UpdateTransaction

class BootGate:
    def __init__(self,state,runner=subprocess.run):
        self.state=Path(state);self.runner=runner
    def docker(self,*args):
        return self.runner(['docker.exe','--context','desktop-linux',*args],capture_output=True,text=True,check=True,timeout=20).stdout.strip()
    def read(self,p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
    def plan(self):
        p=self.state/'activation-plan.json'; receipt=self.read(self.state/'activation.json')
        if set(receipt)!={'state','plan_sha256'} or receipt['state']!='Active' or digest(p)!=receipt['plan_sha256']: raise RuntimeError('Activation receipt not valid')
        m=self.read(p)
        if m.get('schema')!=1 or m.get('activation_authorized') is not False: raise RuntimeError('Activation plan invalid')
        stage=Path(m['docker_stage']); dm=stage/'manifest.json'
        if digest(dm)!=m['docker_manifest']: raise RuntimeError('Docker stage manifest drift')
        if self.read(dm)['files']!=m['docker_files']: raise RuntimeError('Docker plan mismatch')
        return m,self.read(dm)
    def pending_update(self):
        p=self.state/'update.db'
        if not p.exists(): return None
        with closing(sqlite3.connect(p,timeout=2)) as db:
            return db.execute('SELECT old,new FROM update_intent WHERE id=1').fetchone()
    def mode(self):
        p=self.state/'controller.db'
        if not p.exists(): return 'normal'
        with closing(sqlite3.connect(p,timeout=2)) as db:
            row=db.execute('SELECT data FROM coordination WHERE id=1').fetchone()
        if row is None: raise RuntimeError('Controller state missing')
        return json.loads(row[0])['mode']
    def expected_image(self,dm,actual_compose,baseline_compose,*,candidate_image=None):
        row=self.pending_update(); receipt=self.state/'image-state.json'
        original=dm['baseline']['image']; expected=original
        if receipt.exists(): expected=UpdateTransaction.image(self.read(receipt)['image'])
        from wud_baseline import accepted,expected_projection
        committed=accepted(self.state)
        if committed:
            if row:raise RuntimeError('Standalone update conflicts with WUD baseline')
            expected='sha256:'+expected_projection(self.state,'ollama')[0]['image']
        if candidate_image is not None:
            if row or self.mode()!='maintenance':raise RuntimeError('Candidate verification outside settled maintenance')
            expected=UpdateTransaction.image('sha256:'+candidate_image)
        current=actual_compose['services']['ollama']['image']; original_ref=baseline_compose['services']['ollama']['image']
        allowed={expected}
        if row:
            if self.mode()!='maintenance': raise RuntimeError('Pending update outside maintenance')
            allowed.update(UpdateTransaction.image(x) for x in row)
        if current==original_ref and original in allowed: allowed_ref=original
        elif current in allowed: allowed_ref=current
        else: raise RuntimeError('Canonical image drift')
        baseline_compose['services']['ollama']['image']=current
        if baseline_compose!=actual_compose: raise RuntimeError('Canonical Compose drift beyond authorized image')
        return allowed_ref,row
    def files(self,*,candidate_image=None):
        m,dm=self.plan(); stage=Path(m['docker_stage'])
        for row in m['worker_files']:
            if digest(row['path'])!=row['candidate']: raise RuntimeError('Worker candidate drift: '+row['name'])
        image=None; pending=None
        for row in m['docker_files']:
            p=Path(row['path'])
            if row['name']=='compose.yaml':
                candidate=stage/'candidate'/row['name']
                if digest(candidate)!=row['candidate']: raise RuntimeError('Staged Compose drift')
                image,pending=self.expected_image(dm,self.read(p),self.read(candidate),candidate_image=candidate_image)
            elif digest(p)!=row['candidate']: raise RuntimeError('Docker source drift: '+row['name'])
        for name,h in dm['runtime'].items():
            if digest(stage/'runtime'/name)!=h: raise RuntimeError('Mounted gateway runtime drift')
        if digest(stage/'key.bin')!=dm['keyHash'] or digest(self.state/'gateway.key')!=dm['keyHash']: raise RuntimeError('Gateway key drift')
        # Verify the exact key that the accepted Whisper Compose binds.
        if digest(self.state/'whisper.key')!=digest(Path(r'D:\Docker\Maintenance\AWAC-Isolation-20261129-025144-699')/'key.bin'): raise RuntimeError('Whisper key drift')
        return image,pending
    def live(self,config,*,allow_update=False,candidate_image=None,candidate_service='ollama'):
        local_names={'local-whispersubs-gpu-worker','local-whispersubs-chunk-proxy'}
        if candidate_service!='ollama':
            from wud_schema2 import sha
            if candidate_service not in local_names or not sha(candidate_image) or self.mode()!='maintenance' or self.pending_update():raise RuntimeError('Local candidate verification outside settled maintenance')
        expected,pending=self.files(candidate_image=candidate_image if candidate_service=='ollama' else None); ids=self.docker('ps','-aq').splitlines()
        if not ids: raise RuntimeError('No Docker containers')
        containers=json.loads(self.docker('inspect',*ids)); by={c['Name']:c for c in containers}
        report={'errors':[],'containers':[{'name':c['Name'],'ports':c['NetworkSettings'].get('Ports'),'networks':[{'name':n,'aliases':v.get('Aliases')} for n,v in c['NetworkSettings']['Networks'].items()]} for c in containers]}
        validate(report,True)
        b,g,w,p=(by[n] for n in ('/ollama','/awac-gateway','/local-whispersubs-gpu-worker','/local-whispersubs-chunk-proxy'))
        for c,project,service in ((b,'local-ai','ollama'),(g,'local-ai','awac-gateway'),(w,config['whisper_project'],'whisper-subs-worker'),(p,config['whisper_project'],'whisper-chunk-proxy')):
            l=c['Config']['Labels']
            if l.get('com.docker.compose.project')!=project or l.get('com.docker.compose.service')!=service: raise RuntimeError('Compose ownership drift')
        if not b['State']['Running'] or not g['State']['Running'] or not p['State']['Running']: raise RuntimeError('Required container not running')
        from wud_baseline import accepted,expected_projection
        from wud_strict import verify as verify_strict
        # Local image tags and all protected Compose sources remain unchanged.
        # Only the reviewed target may have a provisional identity in maintenance.
        for service,container in (("local-whispersubs-gpu-worker",w),("local-whispersubs-chunk-proxy",p)):
            committed=accepted(self.state,service)
            provisional=candidate_service==service
            if committed or provisional or (self.state/'wud-strict-baseline.json').exists():
                reviewed,_=expected_projection(self.state,service)
                if provisional:reviewed=dict(reviewed,image=candidate_image)
                if service=='local-whispersubs-gpu-worker' and not container['State']['Running'] and not provisional:
                    # The existing network/port checks below still apply. An intentionally
                    # stopped worker has no active endpoint projection to compare.
                    if container['Image']!='sha256:'+reviewed['image']:raise RuntimeError('Stopped worker image drift')
                else:verify_strict(container,reviewed)
        if b['Image']!=expected and not (allow_update and pending and b['Image'] in pending): raise RuntimeError('Running image drift')
        if set(w['NetworkSettings']['Networks'])!={config['whisper_network']} or any((w['NetworkSettings'].get('Ports') or {}).values()) or w['HostConfig'].get('PortBindings'): raise RuntimeError('Whisper backend bypass')
        if set(p['NetworkSettings']['Networks'])!={config['whisper_network'],'homelab-network'}: raise RuntimeError('Whisper proxy topology drift')
        for n,names in [('awac-ollama-private',{'ollama','awac-gateway'}),(config['whisper_network'],{'local-whispersubs-gpu-worker','local-whispersubs-chunk-proxy'} if w['State']['Running'] else {'local-whispersubs-chunk-proxy'})]:
            rows=json.loads(self.docker('network','inspect',n))
            if len(rows)!=1 or rows[0]['Internal'] is not True or {v['Name'] for v in (rows[0].get('Containers') or {}).values()}!=names: raise RuntimeError('Private network membership drift')
        return True
    def pristine(self):
        p=self.state/'controller.db'
        with closing(sqlite3.connect(p,timeout=2)) as db:
            row=db.execute('SELECT data FROM coordination WHERE id=1').fetchone()
            s=json.loads(row[0]);return s['mode']=='normal' and s['target'] is None and s['snapshots']=={} and not db.execute('SELECT 1 FROM events LIMIT 1').fetchone() and not db.execute('SELECT 1 FROM ownership LIMIT 1').fetchone() and not db.execute('SELECT 1 FROM lease_intent LIMIT 1').fetchone()
