"""Read-only production evidence. No operation grants deployment authority."""
import hashlib,json,sqlite3,subprocess,time,threading,uuid
from pathlib import Path
from contextlib import closing
from workload_production import ProductionTasks,MAINTENANCE_TASKS,TRAINING_TASKS
from win_pipe import client
from initial_activation import atomic_json
from wud_schema2 import Records, file_bytes, strict_json, digest, identifier, sha as valid_hash
from wud_strict import verify as verify_strict
from wud_candidate_identity import registry_identity
from wud_local_identity import local_identity
from wud_kuma import KumaEvidence

SERVICES={'ollama','local-whispersubs-gpu-worker','local-whispersubs-chunk-proxy'}
WUD=Path(r'D:\Docker\Maintenance\WUD-Custom-Updates')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def db_read(path,queries):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('BEGIN')
        return [db.execute(q).fetchall() for q in queries]
def json_file(path):
    raw=path.read_bytes()
    return json.loads(raw.decode('utf-8-sig')),hashlib.sha256(raw).hexdigest()
class Evidence:
    def __init__(self,state,gate,config,gateway,wud=WUD,runner=subprocess.run):
        self.state=Path(state);self.gate=gate;self.config=config;self.gateway=gateway;self.wud=Path(wud);self.runner=runner
    def kuma_baseline(self,service):return KumaEvidence(self).baseline(service)
    def kuma_fresh(self,service,baseline):return KumaEvidence(self).fresh(service,baseline)
    def docker(self,*args):
        return json.loads(self.runner(['docker.exe','--context','desktop-linux',*args],capture_output=True,text=True,check=True,timeout=20).stdout)
    def persist(self,job,data):
        # Fixed controller-owned location, never a caller-supplied path.
        p=self.state/("wud-evidence-"+job["service"]+".json")
        atomic_json(p,{"job":job["id"],"data":data,"mutation_authorized":False})
        return sha(p)
    def verify_registry_candidate(self,candidate):
        def raw_manifest(ref):
            return self.runner(['docker.exe','--context','desktop-linux','buildx','imagetools','inspect','--raw',ref],capture_output=True,check=True,timeout=20).stdout
        return registry_identity('ollama',candidate,lambda image:self.docker('image','inspect',image),raw_manifest)
    def verify_local_candidate(self,service,candidate,*,deployed=False):
        policy=strict_json(file_bytes(self.state/'wud-local-provenance-map.json'))[service]
        key=file_bytes(self.state/'wud-builder.key',32)
        attestation=strict_json(file_bytes(self.wud/'awac-build-attestation-v2.json'))
        rows=self.docker('container','inspect',service)
        if len(rows)!=1 or rows[0]['Name']!='/'+service:raise RuntimeError('container identity mismatch')
        return local_identity(service,candidate,policy,key,attestation,lambda image:self.docker('image','inspect',image),rows[0],deployed=deployed)
    def candidate_gate_args(self,service,candidate_image):
        if candidate_image is None:return {}
        if service not in SERVICES or not valid_hash(candidate_image):raise ValueError('unsupported candidate transition')
        return {'candidate_image':candidate_image,**({'candidate_service':service} if service!='ollama' else {})}
    def schema2(self,service,generation,transaction):
        records=Records(self.wud)
        approval,approval_hash=records.approval(service,generation,transaction)
        candidate=approval["candidate"]
        identity=None;local=None
        if candidate['kind']=='registry':
            def raw_manifest(ref):
                return self.runner(['docker.exe','--context','desktop-linux','buildx','imagetools','inspect','--raw',ref],capture_output=True,check=True,timeout=20).stdout
            identity=registry_identity(service,candidate,lambda image:self.docker('image','inspect',image),raw_manifest)
        else:
            local=self.verify_local_candidate(service,candidate)
        if records.approval(service,generation,transaction)[1]!=approval_hash:raise RuntimeError('approval changed during observation')
        return {"approval_sha256":approval_hash,"candidate_sha256":digest(candidate),"registry_identity":identity,"local_provenance_verified":local is not None,"local_identity":local,"breaker":records.breaker(),"mutation_authorized":False}
    def reconcile(self,service,generation,transaction,previous_generation,fence):
        records=Records(self.wud)
        approval,ah=records.approval(service,previous_generation,transaction,allow_expired=True)
        attempt,th=records.attempt(approval,ah,fence)
        breaker=records.breaker()
        terminal=None
        if attempt["phase"]=="TerminalReceiptCommitted":
            receipt,rh=records.terminal(attempt,th)
            terminal={"record_sha256":rh,"receipt_sha256":receipt["receipt_sha256"],"outcome":receipt["outcome"]}
        observed=self.snapshot(service)
        strict=self.strict(service)
        # Observations can only report discrepancy, never authorize recovery or release.
        result={"transaction":transaction,"generation":generation,"previous_generation":previous_generation,"attempt_sha256":th,"approval_sha256":ah,"phase":attempt["phase"],"terminal":terminal,"breaker":breaker,"docker_image":observed["image"]["id"],"strict_sha256":strict["projection_sha256"],"workload_sha256":digest({k:observed[k] for k in ("mode","target","boundaries","tasks","gateway","training_owners","training_intents")}),"mutation_authorized":False,"release_authorized":False}
        # Reject torn observations across an externally changed journal.
        if records.approval(service,previous_generation,transaction,allow_expired=True)[1]!=ah or records.attempt(approval,ah,fence)[1]!=th or records.breaker()!=breaker or (terminal and records.terminal(attempt,th)[1]!=rh):raise RuntimeError("WUD records changed during collection")
        return result
    def strict(self,service,*,candidate_image=None):
        if service not in SERVICES:raise ValueError("unsupported service")
        from wud_baseline import expected_projection
        expected,baseline_hash=expected_projection(self.state,service)
        if candidate_image is not None:
            if not valid_hash(candidate_image):raise ValueError('unsupported candidate transition')
            expected=dict(expected,image=candidate_image)
        rows=self.docker("container","inspect",service)
        if len(rows)!=1 or rows[0]["Name"]!="/"+service:raise RuntimeError("identity mismatch")
        if self.gate.live(self.config,allow_update=True,**self.candidate_gate_args(service,candidate_image)) is not True:raise RuntimeError("topology failed")
        return {"projection_sha256":verify_strict(rows[0],expected),"image":rows[0]["Image"],"baseline_sha256":baseline_hash,"mutation_authorized":False}
    def snapshot(self,service,*,candidate_image=None):
        if service not in SERVICES: raise ValueError('unsupported service')
        rows=self.docker('container','inspect',service)
        if len(rows)!=1 or rows[0]['Name']!='/'+service:raise RuntimeError('container identity mismatch')
        c=rows[0]; image=self.docker('image','inspect',c['Image'])
        if len(image)!=1 or image[0]['Id']!=c['Image']:raise RuntimeError('image identity mismatch')
        cfg=c['HostConfig']; ns=c['NetworkSettings']; labels=c['Config']['Labels'] or {}
        topology=self.gate.live(self.config,allow_update=True,**self.candidate_gate_args(service,candidate_image))
        if topology is not True: raise RuntimeError('topology failed')
        # Do not expose environment variables, command lines, credentials or task arguments.
        container={'id':c['Id'],'image':c['Image'],'running':c['State']['Running'],'networks':sorted(ns['Networks']), 'ports':ns.get('Ports'), 'gpu_requests':cfg.get('DeviceRequests'), 'privileged':cfg.get('Privileged'), 'devices':cfg.get('Devices'), 'mounts':[{k:m.get(k) for k in ('Type','Source','Destination','RW')} for m in c['Mounts']], 'project':labels.get('com.docker.compose.project'),'service':labels.get('com.docker.compose.service')}
        if container['privileged'] or container['devices']:raise RuntimeError('unexpected privileged/device access')
        if service=='local-whispersubs-chunk-proxy' and container['gpu_requests']:raise RuntimeError('unexpected proxy GPU access')
        boundaries={}
        for n in ('photoprism','hevc','whisper'):
            gate,tickets=db_read(self.state/(n+'.db'),['SELECT closed FROM gate WHERE id=1','SELECT COUNT(*) FROM tickets'])
            if len(gate)!=1 or gate[0][0] not in (0,1):raise RuntimeError('invalid boundary')
            boundaries[n]={'closed':bool(gate[0][0]),'tickets':tickets[0][0]}
        coord,owners,intents=db_read(self.state/'controller.db',['SELECT data FROM coordination WHERE id=1','SELECT COUNT(*) FROM ownership','SELECT COUNT(*) FROM lease_intent'])
        s=json.loads(coord[0][0]); tasks=ProductionTasks(MAINTENANCE_TASKS+TRAINING_TASKS,self.runner)
        task_states={n:tasks.evidence(n) for n in tasks.names}
        # Presence and byte fingerprints are observations, not authorization or proof of lock ownership.
        files={}
        for n in ('production-deployment-approved.json','deployment-blocked.json','manual-bridge/enabled.json'):
            p=self.wud/n; files[n]={'present':p.is_file(),'sha256':sha(p) if p.is_file() else None}
        journal=self.wud/'attempt-journal'; attempts={p.name:sha(p) for p in sorted(journal.glob('*.json'))}
        activation,activation_hash=json_file(self.state/'backend-transaction.json')
        g=self.gateway.command('status')
        return {'service':service,'container':container,'image':{'id':image[0]['Id'],'platform':image[0]['Os']+'/'+image[0]['Architecture'],'repo_digests':image[0].get('RepoDigests') or []},'topology_gate':True,'boundaries':boundaries,'mode':s['mode'],'target':s['target'],'training_owners':owners[0][0],'training_intents':intents[0][0],'tasks':task_states,'gateway':{k:g[k] for k in ('admitting','drained','active')},'wud_files':files,'attempts':attempts,'backend_phase':activation['phase'],'backend_hash':activation_hash,'observed_utc':time.time(),'mutation_authorized':False}

class Endpoint:
    """One bounded asynchronous collection at a time; durable result is not authority."""
    def __init__(self,reader):
        self.reader=reader;self.lock=threading.Lock();self.generation=uuid.uuid4().hex;self.job=None;self.reservations=None;self.completion=None
    def dispatch(self,sid,r):
        if sid!='S-1-5-18':raise PermissionError('SYSTEM only')
        if not isinstance(r,dict):raise ValueError('request')
        with self.lock:
            if self.reservations is not None and r=={'action':'reservation-status'}:return self.reservations.status()
            if self.reservations is not None and r.get('action') in ('reserve','validate-reservation','cancel-reservation','verify-locks','verify-drain','finalize-rollback','finalize-candidate'):
                if self.job and self.job['state']=='Running':raise RuntimeError('collector busy')
                if r['action']=='reserve':
                    if set(r)!={'action','service','transaction','generation'} or r['service'] not in SERVICES or not identifier(r['transaction']) or r['generation']!=self.generation:raise PermissionError('invalid reservation request')
                    fn=self.reservations.prepare;args=(r['service'],r['transaction'])
                else:
                    if set(r)!={'action','transaction','fence','generation'} or not identifier(r['transaction']) or not valid_hash(r['fence']) or r['generation']!=self.generation:raise PermissionError('invalid validation request')
                    if r['action'] in ('verify-locks','verify-drain','finalize-rollback','finalize-candidate'):
                        if self.completion is None:raise PermissionError('completion unavailable')
                        fn={'verify-locks':self.completion.locks,'verify-drain':self.completion.drain,'finalize-rollback':self.completion.finalize,'finalize-candidate':self.completion.finalize_candidate}[r['action']]
                    else:fn=self.reservations.cancel if r['action']=='cancel-reservation' else self.reservations.validate
                    args=(r['transaction'],r['fence'])
                job={'id':uuid.uuid4().hex,'state':'Running','operation':r['action']};self.job=job
                threading.Thread(target=self.run_reservation,args=(job,fn,args),daemon=True).start()
                return {'id':job['id'],'generation':self.generation,'mutation_authorized':False}
            if r=={'action':'capabilities'}:return {'schema':2,'generation':self.generation,'operations':['collect','status','strict','schema2','reconcile'],'mutation_authorized':False,**({'reservation_operations':['reserve','validate-reservation','cancel-reservation','reservation-status']+(['verify-locks','verify-drain','finalize-rollback','finalize-candidate'] if self.completion is not None else [])} if self.reservations is not None else {})}
            if ((set(r)=={'action','service'} and r['action'] in ('collect','strict')) or (set(r)=={'action','service','generation','transaction'} and r['action']=='schema2' and r['generation']==self.generation and identifier(r['transaction'])) or (set(r)=={'action','service','generation','transaction','previous_generation','fence'} and r['action']=='reconcile' and r['generation']==self.generation and identifier(r['transaction']) and identifier(r['previous_generation']) and valid_hash(r['fence']))) and r['service'] in SERVICES:
                if self.job and self.job['state']=='Running':raise RuntimeError('collector busy')
                job={'id':uuid.uuid4().hex,'state':'Running','service':r['service'],'operation':r['action']};self.job=job
                if r['action'] in ('schema2','reconcile'):job['transaction']=r['transaction']
                if r['action']=='reconcile':
                    # Never return the fence in status or persist it in observations.
                    args=(r['previous_generation'],r['fence'])
                else:args=()
                threading.Thread(target=self.collect,args=(job,*args),daemon=True).start()
                return {'id':job['id'],'generation':self.generation,'mutation_authorized':False}
            if set(r)=={'action','id','generation'} and r['action']=='status' and r['generation']==self.generation and self.job and r['id']==self.job['id']:
                return dict(self.job,mutation_authorized=False)
            raise PermissionError('unsupported operation or stale generation')
    def run_reservation(self,job,fn,args):
        try:result=dict(fn(*args),state="Complete")
        except Exception as e:result={"state":"Failed","error_type":type(e).__name__}
        with self.lock:job.update(result)
    def collect(self,job,*args):
        try:
            if job['operation']=='reconcile':
                data=self.reader.reconcile(job['service'],self.generation,job['transaction'],*args)
                result={'state':'Complete','sha256':self.reader.persist(job,data),**data}
            elif job['operation']=='schema2':
                data=self.reader.schema2(job['service'],self.generation,job['transaction'])
                result={'state':'Complete','sha256':self.reader.persist(job,data),**data}
            elif job['operation']=='strict':
                data=self.reader.strict(job['service'])
                result={'state':'Complete','sha256':self.reader.persist(job,data),**data}
            else:
                data=self.reader.snapshot(job['service'])
                result={'state':'Complete','sha256':self.reader.persist(job,data),'mode':data['mode'],'topology_gate':data['topology_gate'],'image':data['image']['id'],'backend_phase':data['backend_phase'],'training_owners':data['training_owners'],'training_intents':data['training_intents']}
            # Existing pipe has a 4096-byte frame. Return bounded summary, not raw inspection.
        except Exception as e:result={'state':'Failed','error_type':type(e).__name__}
        with self.lock:job.update(result)

def query(service,timeout=240):
    def invoke(r):
        response=client('AWAC-WUD-Reservation-v2',r)
        if response.get('ok') is not True:raise RuntimeError('controller rejected request')
        return response['result']
    job=invoke({'action':'collect','service':service});end=time.monotonic()+timeout
    while time.monotonic()<end:
        r=invoke({'action':'status','id':job['id'],'generation':job['generation']})
        if r['state']!='Running':return r
        time.sleep(.5)
    raise TimeoutError('evidence collection deadline')
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('service',choices=sorted(SERVICES));a=p.parse_args();r=query(a.service);print(json.dumps(r));raise SystemExit(0 if r['state']=='Complete' else 1)
