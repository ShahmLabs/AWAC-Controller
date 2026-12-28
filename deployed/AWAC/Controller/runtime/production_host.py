"""Permanent protected controller entry point. Refuses to start without a verified activation receipt."""
import json,os,sys,time,threading,sqlite3
from contextlib import closing
from pathlib import Path
from boundaries import Boundary
from boot_gate import BootGate
from initial_activation import initialize,atomic_json
from production_runtime import compose
from runtime_host import InstanceLock
from runtime_service import Runtime,Outbox
from worker_dispatch import WorkerDispatch
from win_pipe import Pipe,API
from renewal import Client
from whisper_admission import keyfile
from docker_update_transport import DockerUpdate
from update_transaction import UpdateTransaction
from credential_config import validate
from monitoring_production import read_protected, KumaTransport
from private_ollama import PrivateOllama
from wud_evidence import Evidence, Endpoint
from wud_reservation import Journal, Reservations, FencedBoundary
from wud_completion import Completion

WUD_LOCK=r'D:\Docker\Maintenance\WUD-Custom-Updates\managed-update.lock'
class WudLock:
    def __enter__(self):
        import ctypes as C
        self.a=API();self.h=self.a.CreateFileW(WUD_LOCK,0xC0000000,0,None,4,0x80,None)
        if self.h==C.c_void_p(-1).value: raise RuntimeError('WUD update interlock occupied')
        return self
    def __exit__(self,*args): self.a.CloseHandle(self.h)

def assert_rollback_safe(state):
    state=Path(state)
    # A successful image update changes the canonical baseline; restoring that
    # baseline requires a separately reviewed image reconciliation.
    from wud_baseline import accepted
    if (state/'image-state.json').exists() or any(accepted(state,n) for n in ('ollama','local-whispersubs-gpu-worker','local-whispersubs-chunk-proxy')):raise RuntimeError('Image baseline changed')
    reservation=state/'wud-reservations.db'
    if reservation.exists():
        with closing(sqlite3.connect(reservation.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
            if db.execute('SELECT 1 FROM reservation LIMIT 1').fetchone():raise RuntimeError('Unresolved WUD reservation')
    update=state/'update.db'
    if update.exists():
        with closing(sqlite3.connect(update.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
            if db.execute('SELECT 1 FROM update_intent LIMIT 1').fetchone():raise RuntimeError('Pending image update')
    path=state/'controller.db'
    if not path.exists():return
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        row=db.execute('SELECT data FROM coordination WHERE id=1').fetchone()
        if row is None:raise RuntimeError('Missing coordination state')
        s=json.loads(row[0])
        if s['mode']!='normal' or s['target'] is not None or s['snapshots']!={}:raise RuntimeError('Controller not in stable normal mode')
        for table in ('ownership','lease_intent'):
            if db.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone():raise RuntimeError('Training lease or intent exists')

class Commands:
    def __init__(self,host,gate,state,config,client,reservation=None):
        self.host,self.gate,self.state,self.config,self.client=host,gate,Path(state),config,client
        self.reservation=reservation
    def dispatch(self,sid,request):
        if sid not in self.config['operators']: raise PermissionError('Operator denied')
        action=request.get('action') if isinstance(request,dict) else None
        with self.host.lock:
            if action!='status' and self.reservation is not None and self.reservation.active():raise RuntimeError('WUD reservation active')
            marker=self.state/'backend-rollback-requested.json'
            if action=='prepare-backend-rollback':
                if set(request)!={'action'}:raise ValueError('Invalid rollback request')
                assert_rollback_safe(self.state)
                # Persist the restart fence while holding the same lock as all
                # mode and image commands. New tickets cannot enter closed gates.
                atomic_json(marker,{'state':'Draining'})
                for n in ('photoprism','hevc','whisper'):Boundary(self.state/(n+'.db')).pause()
                self.host.bridge._drain(5)
                if not all(Boundary(self.state/(n+'.db')).paused() for n in ('photoprism','hevc','whisper')):raise RuntimeError('Producer tickets remain; retry after drain')
                assert_rollback_safe(self.state)
                atomic_json(marker,{'state':'Ready'})
                return {'state':'Ready'}
            if action!='status':
                if marker.exists():raise RuntimeError('Backend rollback fenced')
                journal=json.loads((self.state/'backend-transaction.json').read_text(encoding='utf-8-sig'))
                if journal['phase']!='Deployed':raise RuntimeError('Backend activation not committed')
            return self._dispatch(sid,request)
    def _dispatch(self,sid,request):
        action=request.get('action') if isinstance(request,dict) else None
        if action not in ('update','update-rollback'):
            with self.host.lock:
                if action=='acquire' and self.config.get('max_used_mib') is None: raise RuntimeError('GPU idle ceiling not configured')
                if action!='status': self.gate.live(self.config,allow_update=True)
                if action in ('normal','acquire') and self.gate.pending_update(): raise RuntimeError('Update recovery required')
                return self.host.dispatch(sid,request)
        if (action=='update' and set(request)!={'action','image'}) or (action=='update-rollback' and set(request)!={'action'}): raise ValueError('Invalid update request')
        from wud_baseline import accepted
        if accepted(self.state):raise RuntimeError('Use coordinated WUD update route after baseline transition')
        with self.host.lock,WudLock():
            b=self.host.bridge
            if not b.ready or b.r.fault: raise RuntimeError('Controller reconciliation required')
            def mode():
                s=b.u.status();return s['mode'] if s['target'] is None else 'transition'
            def drained():
                s=self.client.command('status');return s['admitting'] is False and s['drained'] is True and s['active']==0
            def interlock():return mode()=='maintenance' and drained()
            def topology():return self.gate.live(self.config,allow_update=True)
            t=DockerUpdate(Path(r'D:\Docker\Compose\ollama'),interlock,topology)
            def verify(image):
                if not topology() or t.current()!=image:return False
                # Read-only private API health, no inference or autoload.
                code="import urllib.request,json;print(json.load(urllib.request.urlopen('http://awac-backend:11434/api/version',timeout=5))['version'])"
                if not t.run('exec','awac-gateway','python','-c',code):return False
                atomic_json(self.state/'image-state.json',{'image':image});return True
            self.gate.live(self.config,allow_update=True)
            tx=UpdateTransaction(self.state/'update.db',mode,drained,t.current,t.replace,verify)
            if action=='update':
                # Retain old image under an exact private rollback tag before replacing.
                if not interlock():raise RuntimeError('Maintenance and drain required')
                old=t.current(); new=UpdateTransaction.image(request['image'])
                local=json.loads(t.run('image','inspect',new))
                if len(local)!=1 or local[0]['Id']!=new or not any(x.startswith(('ollama/ollama@sha256:','docker.io/ollama/ollama@sha256:')) for x in local[0].get('RepoDigests',[])):raise RuntimeError('Expected local official Ollama image digest')
                tag='local/awac-ollama-rollback:'+old[7:]
                tags=t.run('image','ls','--no-trunc','--format','{{.Repository}}:{{.Tag}} {{.ID}}').splitlines()
                existing=[x.split()[-1] for x in tags if x.startswith(tag+' ')]
                if existing and existing!=[old]:raise RuntimeError('Rollback tag collision')
                if not existing:t.run('image','tag',old,tag)
                if t.run('image','inspect',tag,'--format','{{.Id}}')!=old:raise RuntimeError('Rollback image pin failed')
                tx.apply(new)
            else:tx.rollback()
            return {'ok':True,'image':t.current()}

class Telemetry:
    def __init__(self,state,runtime,operators,healthy):
        self.state=Path(state);self.runtime=runtime;self.operators=frozenset(operators);self.healthy=healthy
        self.cache={};self.stop=threading.Event();self.threads=[]
    def sample(self,label,fn):
        try: value=fn()
        except Exception: value='Unavailable'
        self.cache[label]=(time.monotonic(),value)
    def cached(self,label,age):
        stamp,value=self.cache.get(label,(0,'Unavailable'))
        return value if time.monotonic()-stamp<=age else 'Unavailable'
    def start(self,record):
        # Use the bridge's shared client lock, never a competing challenge sequence.
        client=self.runtime.host.bridge.client
        def gateway():
            result=client.command('status')
            return ('Open' if result['admitting'] else 'Closed')+' | '+str(result['active'])+' active | '+('drained' if result['drained'] else 'not drained')
        def models():
            names=PrivateOllama(lambda:False).inventory()
            # Bound output and avoid displaying arbitrary control characters.
            return str(len(names))+' loaded'+(': '+', '.join(''.join(c for c in n[:60] if c.isascii() and c.isprintable()) for n in names[:4]) if names else '')
        def kuma():
            return 'Maintenance active' if KumaTransport(self.state/'credentials.dpapi').read(record)['active'] else 'Maintenance inactive'
        def poll(label,fn,interval):
            while not self.stop.is_set():
                self.sample(label,fn)
                self.stop.wait(interval)
        for label,fn,interval in [('gateway',gateway,5),('models',models,15),('kuma',kuma,60)]:
            t=threading.Thread(target=poll,args=(label,fn,interval),daemon=True);self.threads.append(t);t.start()
    def close(self):
        self.stop.set()
        # Read-only subprocesses have their own timeouts; no new calls after stop.
        for t in self.threads:t.join(.2)
    def read(self,name,fn):
        try:
            path=self.state/name
            with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.12)) as db:
                db.execute('BEGIN')
                return fn(db)
        except Exception:return None
    @staticmethod
    def controller(db):
        s=json.loads(db.execute('SELECT data FROM coordination WHERE id=1').fetchone()[0])
        mode,target=s['mode'],s['target']
        if mode not in ('normal','maintenance','training') or target not in (None,'normal','maintenance','training'):raise ValueError()
        lease=bool(db.execute('SELECT 1 FROM ownership LIMIT 1').fetchone())
        intent=db.execute('SELECT action FROM lease_intent WHERE id=1').fetchone()
        if intent and intent[0] not in ('acquire','release'):raise ValueError()
        event=db.execute('SELECT payload,delivered FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        last='No committed mode event'
        if event:
            e=json.loads(event[0]);m=e.get('mode')
            if m in ('normal','maintenance','training'):last='Committed '+m+'; '+('submitted to ServiceAPI' if event[1]==1 else 'notification pending')
        pending=db.execute('SELECT COUNT(*) FROM events WHERE delivered=0').fetchone()[0]
        return mode,target,lease,intent[0] if intent else None,last,pending
    @staticmethod
    def boundary(db,producer=None):
        closed=db.execute('SELECT closed FROM gate WHERE id=1').fetchone()[0]
        if closed not in (0,1):raise ValueError()
        n=db.execute('SELECT COUNT(*) FROM tickets' + (' WHERE producer=?' if producer else ''), (producer,) if producer else ()).fetchone()[0]
        return ('Closed' if closed else 'Open')+' | '+str(n)+' ticket(s)'
    def dispatch(self,sid,request):
        if sid not in self.operators:raise PermissionError('Operator denied')
        if request!={'action':'telemetry'}:raise ValueError('Read-only telemetry only')
        result=dict.fromkeys(('Ollama','WhisperSubs','HEVC encoding','PhotoPrism','Nextcloud','Training lease','Transition','Ollama update','Monitoring','Last event','Controller health'),'Unavailable')
        c=self.read('controller.db',self.controller)
        if c is not None:
            mode,target,lease,intent,last,pending=c
            result['Training lease']=('Held' if lease else 'None recorded')+(' | '+intent+' intent' if intent else '')
            result['Transition']=mode+' -> '+target if target else ('Lease '+intent+' pending' if intent else 'Committed '+mode)
            result['Last event']=last
            result['Monitoring']=str(pending)+' queued event(s) | '+('ServiceAPI submission OK' if self.runtime.notification_ok is True else 'Submission failed' if self.runtime.notification_ok is False else 'Submission not observed')
        b=self.runtime.host.bridge
        result['Controller health']='Fault or topology check failed' if b.r.fault or not self.healthy.is_set() else 'Ready flag set' if b.ready else 'Not ready / draining'
        for label,db,producer in [('WhisperSubs','whisper.db',None),('HEVC encoding','hevc.db','hevc-validation'),('PhotoPrism','photoprism.db',None),('Nextcloud','hevc.db','nextcloud-hevc')]:
            value=self.read(db,lambda conn:self.boundary(conn,producer))
            if value is not None:result[label]=value
        # Do not infer actual gateway admission from the renewal flag.
        result['Ollama']='Gateway '+self.cached('gateway',15)+' | Models '+self.cached('models',45)
        result['Monitoring']+=' | Kuma: '+self.cached('kuma',120)
        try:
            if Path(r'D:\Docker\Compose\ollama\.awac-update-ambiguous.json').exists():result['Ollama update']='Docker outcome ambiguous'
            elif not (self.state/'update.db').exists():result['Ollama update']='No transaction database'
            else:
                pending=self.read('update.db',lambda db:bool(db.execute('SELECT 1 FROM update_intent LIMIT 1').fetchone()))
                if pending is not None:result['Ollama update']='Pending recovery' if pending else 'No pending intent'
        except Exception:pass
        return result

def main(root):
    if API().process_sid()!='S-1-5-18':raise PermissionError('SYSTEM required')
    root=Path(root);state=root/'state'; lock=InstanceLock(state/'boot.lock'); runtime=None;pipes=[];telemetry=None
    try:
        reservation=Journal(state/'wud-reservations.db')
        if reservation.active():
            for n in ('photoprism','hevc','whisper'):
                if (state/(n+'.db')).is_file():Boundary(state/(n+'.db')).pause()
        if (state/'backend-rollback-requested.json').exists():raise RuntimeError('Backend rollback restart fence')
        config=json.loads((state/'config.pending.json').read_text(encoding='utf-8-sig'))
        secrets=read_protected(state/'credentials.dpapi'); token=secrets['kuma'];service=secrets['service']
        validate(config,token,service)
        gate=BootGate(state)
        if reservation.active():
            from wud_restart_recovery import serve_recovery
            serve_recovery(state,gate,config,Client(('127.0.0.1',11435),keyfile(state/'gateway.key')),reservation,Pipe)
            raise RuntimeError('Recovery completed; restart controller through scheduler')
        # If Docker Desktop is not yet available, exit nonzero; Task Scheduler retries.
        gate.live(config,allow_update=True)
        if gate.pending_update() and gate.mode()!='maintenance':raise RuntimeError('Update recovery mode mismatch')
        factory,whisper,key,service_api=compose(state,config,state/'gateway.key',state/'whisper.key',verified=True)
        boundaries={n:Boundary(state/(n+'.db')) for n in ('photoprism','hevc','whisper')}
        healthy=threading.Event();healthy.set()
        def build():
            bridge=factory()
            try:
                initialize(state,boundaries,lambda:gate.live(config,allow_update=True),gate.pristine)
                policy=bridge.r.policy
                bridge.r.policy=lambda:healthy.is_set() and not gate.pending_update() and not reservation.active() and policy()
                return bridge
            except BaseException:bridge.close();raise
        admission_lock=threading.RLock()
        runtime=Runtime(state/'controller.lock',build,config['operators'],FencedBoundary(whisper,reservation,admission_lock),key,('127.0.0.1',11436),Outbox(state/'controller.db',service_api.submit))
        commands=Commands(runtime.host,gate,state,config,Client(('127.0.0.1',11435),keyfile(state/'gateway.key')),reservation)
        workers=WorkerDispatch(runtime.host,{n:boundaries[n] for n in ('photoprism','hevc')},config['operators'])
        def worker(sid,r):
            if r.get('action') not in ('worker-enter','worker-leave'):raise PermissionError('Worker commands only')
            if r['action']=='worker-enter':
                with admission_lock:
                    if not healthy.is_set() or reservation.active():return {'admitted':False}
                    return workers.dispatch(sid,r)
            return workers.dispatch(sid,r)
        telemetry=Telemetry(state,runtime,config['operators'],healthy)
        telemetry.start(config['kuma_record'])
        wud_endpoint=Endpoint(Evidence(state,gate,config,runtime.host.bridge.client))
        # Deliberately expose evidence only until the joint WUD deployment route is reviewed.
        # No caller flag or presence of an approval file enables new reservations.
        # Existing unresolved reservations still enter the dedicated recovery-only path above.
        wud_pipe=Pipe('AWAC-WUD-Reservation-v2',['S-1-5-18'],wud_endpoint.dispatch)
        pipes.append(wud_pipe);wud_pipe.start()
        for name,fn in [('AWAC-Production',commands.dispatch),('AWAC-Workers',worker),('AWAC-Telemetry',telemetry.dispatch)]:
            p=Pipe(name,config['operators'],fn);pipes.append(p);p.start()
        print('AWAC controller started',flush=True)
        last_check=time.monotonic()
        while True:
            time.sleep(2)
            if any(p.failure or not p.thread.is_alive() for p in pipes):raise RuntimeError('Pipe listener failure')
            if not runtime.listener.is_alive():raise RuntimeError('Admission listener failure')
            # Check deployment when no transition/update is executing. No GPU or inference probes here.
            if time.monotonic()-last_check>=30 and runtime.host.lock.acquire(blocking=False):
                try:gate.live(config,allow_update=True)
                except BaseException:healthy.clear();raise
                finally:
                    last_check=time.monotonic();runtime.host.lock.release()
    finally:
        if telemetry is not None:telemetry.close()
        for p in reversed(pipes):
            try:p.close()
            except TimeoutError:os._exit(1)
        try:
            if runtime is not None:runtime.close()
        finally:lock.close()
if __name__=='__main__':
    try:main(sys.argv[1])
    except Exception as e:print('AWAC startup/runtime blocked: '+type(e).__name__,file=sys.stderr);sys.exit(1)
