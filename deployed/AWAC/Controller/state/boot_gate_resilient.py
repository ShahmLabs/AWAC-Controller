"""Production startup guard. Read-only checks of deployed hashes and live isolation.
All configuration and receipts must reside in a SYSTEM/administrator-only state directory.
"""
import json,hashlib,re,subprocess,sqlite3,time
from pathlib import Path
from contextlib import closing
from topology_gate import validate
from runtime_preparation import digest
from update_transaction import UpdateTransaction

# Only this exact row is monitoring-only. No broad path or name exemption.
MONITOR_ROW={
    'name':'Collect-KumaHealth.ps1',
    'path':r'D:\Docker\Maintenance\Kuma-Collectors\Collect-KumaHealth.ps1',
    'candidate':'A7804BA14E146178F532D0C801A083CB2CE1EF4AB9CB7F2FA56306AAB8A77726',
}
REVIEWED='36505C5223EC34796A8DEE4E8F611C093F7CAD89DE4AD50455432D9978B4342A'
NETWORK_SCRIPT=Path(r'D:\Scripts\Docker\Ensure-DockerSharedNetwork.ps1')
REVIEWED_SHARED_COLLECTOR='2F46C48B7760A0C0306380B3DF55605F28FFD3C1B9701825E31C99F84DF37158'
REVIEWED_NETWORK='8FA30BEE4D010DC8A65E34F20C1CA149BDB402F33C66E686917B488956FDD168'


class DockerReadUnavailable(RuntimeError):
    pass

class BootGate:
    def __init__(self,state,runner=subprocess.run):
        self.state=Path(state);self.runner=runner
        self.script_warnings={}
        self.monitor_status=('Not checked',None)
    def docker(self,*args):
        try:
            # Decode in this thread. A text-mode Windows pipe reader can die and return None.
            result = self.runner(['docker.exe', '--context', 'desktop-linux', *args],
                                 capture_output=True, check=True, timeout=20,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            if not isinstance(result.stdout, bytes) or not result.stdout.strip():
                raise DockerReadUnavailable('Empty Docker response: ' + args[0])
            return result.stdout.decode('utf-8-sig').strip()
        except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
            # Classify only failures of this read-only Docker transport. Do not
            # retry integrity errors or authorization errors as transport errors.
            raise DockerReadUnavailable('Docker read failed: '+str(args[0])+' ('+type(exc).__name__+')') from exc
    def inspect_rows(self, *args):
        try:
            rows = json.loads(self.docker(*args))
        except (ValueError, RecursionError) as exc:
            raise DockerReadUnavailable('Invalid Docker inspection JSON') from exc
        if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
            raise DockerReadUnavailable('Incomplete Docker inspection')
        return rows

    def startup_live(self,config,*,fenced=lambda:False,sleep=time.sleep,progress=None):
        # Startup-only retry. Nothing is admitted until all live checks pass.
        # Windows servicing can delay Docker Desktop logon well beyond five minutes.
        retry_delays = (2, 4, 8, 15, 30) + (60,) * 24
        for delay in (*retry_delays, None):
            if (self.state/'backend-rollback-requested.json').exists() or fenced():
                raise RuntimeError('Startup recovery fenced')
            try:
                result=self.live(config,allow_update=True)
                if result is not True: raise RuntimeError('Startup validation incomplete')
                if (self.state/'backend-rollback-requested.json').exists() or fenced():
                    raise RuntimeError('Startup recovery fenced')
                return True
            except DockerReadUnavailable:
                if delay is None:raise
                print('AWAC startup Docker read unavailable; retry in '+str(delay)+'s',flush=True)
                if progress is not None:progress()
                sleep(delay)
    def report_script(self,path,problem):
        if self.script_warnings.get(path)==problem:
            return
        if problem is None:
            del self.script_warnings[path]
            print(f'AWAC Docker script verified again: {path}',flush=True)
            return
        self.script_warnings[path]=problem
        message=f'AWAC Docker script warning: {path} {problem}'
        print(message,flush=True)
        try:
            self.runner([r'C:\Windows\System32\eventcreate.exe','/L','APPLICATION',
                         '/SO','AWAC','/T','WARNING','/ID','411','/D',message],
                        capture_output=True,check=True,timeout=5)
        except (OSError,subprocess.SubprocessError) as exc:
            print(f'AWAC event log unavailable: {exc}',flush=True)

    def observe_script(self,path,expected):
        # External Docker scripts are not executed by the controller.
        try:
            actual=digest(path)
        except OSError as exc:
            problem=type(exc).__name__
        else:
            reviewed=path==NETWORK_SCRIPT and actual==REVIEWED_NETWORK
            problem=None if actual==expected or reviewed else f'expected {expected}, got {actual}'
        self.report_script(path,problem)

    def observe_monitor(self,row):
        # The script is neither imported nor executed by AWAC. It has its own
        # maintenance owner. Drift is reported, not treated as an approval.
        try:
            actual=digest(row['path'])
            label=('Original verified' if actual==MONITOR_ROW['candidate'] else
                   'Reviewed verified' if actual in (REVIEWED_SHARED_COLLECTOR, REVIEWED, '0239946F93B52AD2724B491884B0F4B1B2128D0DE3FFBF19010D5264EC8D4DB2', 'D9430C6F1AC052304AE8F1D430758CFB75712885311278EAE866B6A821A528BA', '3155435DE421EDC7C12FE0D1DEB6BBBA7DAA5D0E1AF71ED292003647741D36BC', '51D004F333666FE2C503F977C0E095D1B6533DAC2DE6B244A5695890E8C87410', '422A7B741E5B55279F79C5662E5498CFE33B3E21A4C786FBC93BA6931148CFBF', '4722B68E7AA1E4AF3BE272CD96B4A55E55FF5765B849C17E79447AB592C3233F', '4E7C3E32FE0D05A609FFCFE1B349215130F3D74FEAF811630144D012D42D40A9', '7CC7DB2D868F3EBE9958DC42EEC84B880D6E4812B8497CB789E1CEA31431A8F1', 'CACF00A1EC227C062A97D3ADBF1F737DE3ED22931DAB8C52BCCD2997C7FB2E46', '9FCED12F8FED46479B1A25630BF87F50BB5FDEB1765D59F9A5FFCAE01963A2F3') else 'Unreviewed drift')
        except FileNotFoundError:
            label,actual='Missing',None
        except OSError:
            label,actual='Unreadable',None
        problem=None if label in ('Original verified','Reviewed verified') else f'{label} SHA256={actual}'
        self.report_script(Path(row['path']),problem)
        status=(label,actual)
        if status!=self.monitor_status:
            print('AWAC monitoring integrity: '+label+'; SHA256='+str(actual),flush=True)
            self.monitor_status=status
    def require_monitor_review(self):
        # New managed updates must not begin with unreviewed monitoring.
        # Existing transaction recovery and ordinary mode controls are unaffected.
        self.observe_monitor(MONITOR_ROW)
        if self.monitor_status[0] not in ('Original verified','Reviewed verified'):
            raise RuntimeError('New update blocked: monitoring integrity not reviewed')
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
            elif all(row.get(k)==v for k,v in MONITOR_ROW.items()):
                self.observe_monitor(row)
            elif p.suffix.lower()=='.ps1':
                self.observe_script(p,row['candidate'])
            else:
                if digest(p)!=row['candidate']:
                    raise RuntimeError('Docker source drift: '+row['name'])
        for name,h in dm['runtime'].items():
            if digest(stage/'runtime'/name)!=h: raise RuntimeError('Mounted gateway runtime drift')
        if digest(stage/'key.bin')!=dm['keyHash'] or digest(self.state/'gateway.key')!=dm['keyHash']: raise RuntimeError('Gateway key drift')
        # Verify the exact key that the accepted Whisper Compose binds.
        if digest(self.state/'whisper.key')!=digest(Path(r'D:\Docker\Maintenance\AWAC-Isolation-20261129-025144-699')/'key.bin'): raise RuntimeError('Whisper key drift')
        return image,pending
    def container_inventory(self):
        # An auto-removed container can disappear between the list and inspect.
        # Retry only vanished IDs with a fresh snapshot, never accept Docker's partial output.
        for attempt in range(4):
            ids = self.docker('ps', '-aq', '--no-trunc').splitlines()
            if not ids or not all(re.fullmatch('[0-9a-f]{64}', uid) for uid in ids):
                raise DockerReadUnavailable('Invalid Docker container list')
            try:
                rows = self.inspect_rows('inspect', '--type', 'container', *ids)
                if (len(rows) != len(ids) or [r.get('Id') for r in rows] != ids
                        or any(not isinstance(r.get('Name'), str)
                               or not isinstance(r.get('NetworkSettings'), dict)
                               or not isinstance(r['NetworkSettings'].get('Networks'), dict) for r in rows)):
                    raise DockerReadUnavailable('Incomplete Docker inventory')
                return rows
            except DockerReadUnavailable as error:
                cause = error.__cause__
                if attempt == 3 or not isinstance(cause, subprocess.CalledProcessError) or cause.returncode != 1:
                    raise
                stderr = cause.stderr or b''
                if isinstance(stderr, bytes):
                    stderr = stderr.decode('utf-8', errors='replace')
                lines = stderr.strip().splitlines()
                missing = [re.fullmatch(r'(?:error(?: response from daemon)?: )?no such (?:object|container): ([0-9a-f]{64})',
                                        line.strip(), re.IGNORECASE) for line in lines]
                if not missing or not all(match and match[1] in ids for match in missing):
                    raise

    def live(self,config,*,allow_update=False,candidate_image=None,candidate_service='ollama'):
        local_names={'local-whispersubs-gpu-worker','local-whispersubs-chunk-proxy'}
        if candidate_service!='ollama':
            from wud_schema2 import sha
            if candidate_service not in local_names or not sha(candidate_image) or self.mode()!='maintenance' or self.pending_update():raise RuntimeError('Local candidate verification outside settled maintenance')
        expected,pending=self.files(candidate_image=candidate_image if candidate_service=='ollama' else None)
        containers=self.container_inventory(); by={c['Name']:c for c in containers}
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
            rows=self.inspect_rows('network','inspect',n)
            if len(rows)!=1 or rows[0]['Internal'] is not True or {v['Name'] for v in (rows[0].get('Containers') or {}).values()}!=names: raise RuntimeError('Private network membership drift')
        return True
    def pristine(self):
        p=self.state/'controller.db'
        with closing(sqlite3.connect(p,timeout=2)) as db:
            row=db.execute('SELECT data FROM coordination WHERE id=1').fetchone()
            s=json.loads(row[0]);return s['mode']=='normal' and s['target'] is None and s['snapshots']=={} and not db.execute('SELECT 1 FROM events LIMIT 1').fetchone() and not db.execute('SELECT 1 FROM ownership LIMIT 1').fetchone() and not db.execute('SELECT 1 FROM lease_intent LIMIT 1').fetchone()
