import json,sys,subprocess,pathlib,hashlib,datetime,os
ROOT=pathlib.Path(r'C:\Program Files\AWAC'); STATE=ROOT/'state'; HERE=pathlib.Path(__file__).parent
sys.path.insert(0,str(ROOT))
PIN='1a25c832a67cde85a3bdb695281fb437beffa108569c9fec7978f18de94630e7'
TITLE='AWAC - WhisperSubs exclusive GPU maintenance'
D=['docker.exe','--context','desktop-linux']
def req(ok,msg):
    if not ok: raise RuntimeError(msg)
def run(args,**kw):
    p=subprocess.run(args,capture_output=True,text=True,timeout=45,**kw)
    req(p.returncode==0,'Command failed: '+args[0]);return p.stdout

def sql(q):
    return json.loads(run(D+['exec','local-uptime-kuma','sqlite3','-readonly','-json','/app/data/kuma.db',q]) or '[]')
def rpc(auth,event,args):
    return json.loads(run(D+['exec','-i','local-uptime-kuma','node','-e',(HERE/'KumaRPC.js').read_text()],input=json.dumps({'auth':auth,'event':event,'args':args})))
def planned_hold(state, telemetry):
    if not (state.get('ready') is True and state.get('fault') is False and
            state.get('mode') == 'normal' and 'target' in state and state['target'] is None and
            telemetry.get('WhisperSubs') == 'Closed | 0 ticket(s)'):
        return False
    pause = STATE / 'gaming-whispersubs-pause.json'
    if not pause.is_file():
        return False
    receipt = json.loads(pause.read_bytes())
    if receipt.get('monitors') != [110, 111]:
        return False
    worker = run(D + ['inspect', '-f', '{{.Id}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}', 'local-whispersubs-gpu-worker']).split()
    if worker != [receipt.get('worker'), 'exited', '0', 'false']:
        return False
    return sql("""SELECT id,active FROM monitor WHERE type='http' AND
        ((id=110 AND name='WhisperSubs | GPU Worker Health') OR
         (id=111 AND name='WhisperSubs | Chunk Proxy Health')) ORDER BY id""") == [
        {'id': 110, 'active': 0}, {'id': 111, 'active': 0}
    ] and sql("SELECT active FROM maintenance WHERE id=5 AND title='AWAC - WhisperSubs exclusive GPU maintenance' AND strategy='manual'") == [{'active': 0}]


def main():
    req(hashlib.sha256((ROOT/'win_pipe.py').read_bytes()).hexdigest()==PIN,'AWAC pipe drift')
    from win_pipe import client
    from monitoring_production import read_protected
    from maintenance_exclusion import MutationGate
    try:
        s=client('AWAC-Production',{'action':'status'})
    except OSError as exc:
        if getattr(exc,'winerror',None)!=231: raise
        # Model transitions can keep the command pipe occupied. Only verify an unchanged open gate.
        progress=client('AWAC-Telemetry',{'action':'residency-progress'})
        t=client('AWAC-Telemetry',{'action':'telemetry'})
        if not (progress.get('ok') and progress['result'].get('state') in ('loading','unloading','recovering')
                and t.get('ok') and t['result'].get('Transition')=='Committed normal'
                and t['result'].get('Controller health')=='Ready flag set'
                and str(t['result'].get('WhisperSubs','')).startswith('Open | ')):
            raise
        return set_desired(False,verify_only=True)
    t=client('AWAC-Telemetry',{'action':'telemetry'})
    req(s.get('ok') and t.get('ok'),'Telemetry rejected');s=s['result'];t=t['result']
    # Only authoritative stable state or an explicit training transition with verified closed gate.
    closed=t.get('WhisperSubs')=='Closed | 0 ticket(s)'
    # The workload controller owns this pause. Do not toggle training maintenance.
    if closed and planned_hold(s, t):
        return
    if closed and (s.get('mode')=='training' or s.get('target')=='training'):
        desired=True
    elif s.get('ready') is True and s.get('fault') is False and s.get('target') is None and s.get('mode') in ('maintenance','normal') and t.get('WhisperSubs')=='Open | 0 ticket(s)':
        desired=False
    elif s.get('ready') is True and s.get('fault') is False and s.get('target') is None and s.get('mode') in ('maintenance','normal') and str(t.get('WhisperSubs','')).startswith('Open | '):
        desired=False
    else: raise RuntimeError('Uncertain workload state; existing maintenance retained')
    set_desired(desired,provision='--provision' in sys.argv)

def set_desired(desired,provision=False,verify_only=False):
    from monitoring_production import read_protected
    from maintenance_exclusion import MutationGate
    req(type(desired) is bool,'Invalid maintenance state')
    def report(i):
        print(json.dumps({'record':i,'active':desired,'monitors':[110,111],'utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}),flush=True)
    with MutationGate(STATE).locked():
        monitors=sql('SELECT id,name FROM monitor WHERE id IN (110,111) ORDER BY id')
        req(len(monitors)==2 and all('whispersubs' in x['name'].lower() for x in monitors),'Monitor identity mismatch')
        rows=sql("""SELECT m.id,m.strategy,m.active,
            (SELECT count(*) FROM monitor_maintenance WHERE maintenance_id=m.id) AS total,
            (SELECT count(DISTINCT monitor_id) FROM monitor_maintenance
             WHERE maintenance_id=m.id AND monitor_id IN (110,111)) AS expected,
            (SELECT count(*) FROM maintenance_status_page WHERE maintenance_id=m.id) AS pages
            FROM maintenance m WHERE m.title='%s'""" % TITLE)
        req(len(rows)<=1,'Duplicate maintenance records')
        if rows:
            row=rows[0]
            req(row['id']!=4 and row['strategy']=='manual' and row['total']==row['expected']==2
                and row['pages']==0,'Dedicated maintenance scope drift')
            # Avoid six logins on every idle poll. Mutations still verify scope and read back via Kuma.
            if row['active']==desired:
                return report(row['id'])
        req(not verify_only,'AWAC busy; maintenance mismatch retained for the next stable check')
        auth=read_protected(STATE/'credentials.dpapi')['kuma']
        if not rows:
            req(provision,'Dedicated maintenance not provisioned')
            r=rpc(auth,'addMaintenance',[dict(title=TITLE,description='Managed by AWAC V15; only WhisperSubs 110/111',strategy='manual',active=False,dateRange=[None,None],timeRange=[],timezoneOption='UTC')]);i=r['maintenanceID']
            rpc(auth,'addMonitorMaintenance',[i,[{'id':110},{'id':111}]])
        else:i=rows[0]['id']
        def scope():
            m=rpc(auth,'getMaintenance',[i])['maintenance'];ids=sorted(x['id'] for x in rpc(auth,'getMonitorMaintenance',[i])['monitors']);pages=rpc(auth,'getMaintenanceStatusPage',[i])['statusPages']
            req(i!=4 and m['title']==TITLE and m['strategy']=='manual' and ids==[110,111] and pages==[],'Dedicated maintenance scope drift');return m['active']
        if scope()!=desired:rpc(auth,'resumeMaintenance' if desired else 'pauseMaintenance',[i])
        req(scope()==desired,'Maintenance state readback failed')
        report(i)
def log(msg):
    p=STATE/'whispersubs-monitor-v15'/'sync.log'
    if not p.parent.is_dir():return
    if p.exists() and p.stat().st_size>512*1024:os.replace(p,p.with_suffix('.previous.log'))
    with p.open('a',encoding='utf-8') as f:f.write(datetime.datetime.now(datetime.timezone.utc).isoformat()+' '+msg+'\n')
if __name__=='__main__':
    try:main();log('PASS: maintenance state verified')
    except Exception as e:
        msg='HOLD: '+str(e);print(msg,file=sys.stderr,flush=True)
        try:log(msg)
        except OSError:pass
        sys.exit(1)
