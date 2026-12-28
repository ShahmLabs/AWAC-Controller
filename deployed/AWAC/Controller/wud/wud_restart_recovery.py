from wud_release import protection,pending,response
"""Recovery-only controller listener. No normal runtime or mutation authority.
Only a verified terminal outcome with a committed WUD receipt can release a stale fence.
"""
import threading,time,secrets,uuid
from types import SimpleNamespace
from wud_schema2 import Records,fields,require,digest
from wud_completion import Completion
from wud_reservation import Reservations
from wud_evidence import Endpoint

class RestartRecovery(Completion):
    def finalize(self,transaction,fence,*,candidate_route=False):
        row=self.bound(transaction,fence)
        require(row['generation']!=self.r.generation,'restart recovery requires different generation')
        require(row['phase'] in ('Reserved','Finalizing','RestoredPendingRelease'),'unresolved mutation or closing state')
        records=self.records()
        def authority():
            a,h=records.read('awac-recovery-v2.json','wud-awac-recovery-v2')
            fields(a,'schema transaction service previous_generation generation approval candidate fence baseline terminal receipt issued expires outcome')
            require(type(a['schema']) is int and a['schema']==2 and a['outcome']==('Healthy' if candidate_route else 'RollbackHealthy'),'recovery route')
            for k in ('transaction','service','approval','candidate','fence','baseline'):require(a[k]==row[k],'recovery binding')
            require(a['previous_generation']==row['generation'] and a['generation']==self.r.generation,'recovery generation')
            now=self.r.clock();require(type(a['issued']) is int and type(a['expires']) is int and a['issued']<=now<a['expires'] and 0<a['expires']-a['issued']<=300,'recovery expired')
            approval,ah=records.approval(row['service'],row['generation'],transaction,allow_expired=True)
            require(ah==row['approval'] and digest(approval['candidate'])==row['candidate'],'approval drift')
            attempt,th=records.attempt(approval,ah,fence)
            require(attempt['phase']=='TerminalReceiptCommitted' and attempt['baseline']==row['baseline'],'attempt not committed')
            terminal,rh=records.terminal(attempt,th)
            require(terminal['outcome']==a['outcome'] and a['terminal']==rh and a['receipt']==terminal['receipt_sha256'],'recovery receipt binding')
            return h,rh,terminal['receipt_sha256'],approval['candidate']
        with self.r.lock:
            require(self.r.journal.read()==row,'reservation changed')
            proof=authority()
            guard,release=protection(records,row,proof,self.r.clock)
            if row['phase']=='RestoredPendingRelease' and release is None:return response(row)
            for b in self.r.boundaries.values():b.pause()
            require(all(b.paused() for b in self.r.boundaries.values()),'producer tickets remain')
            baseline=None
            if candidate_route:
                from wud_baseline import transition
                baseline=transition(self.r.reader,row,proof[3],proof[2])
                snap=self.r.reader.snapshot(row['service'],candidate_image=baseline['image'])
                require(snap['container']['running'] and snap['backend_phase']=='Deployed' and snap['image']['id']=='sha256:'+baseline['image'],'candidate workload not healthy')
            else:
                require(digest(self.r.reader.strict(row['service']))==row['baseline'],'rollback baseline drift')
                snap=self.r.reader.snapshot(row['service'])
            require(snap['mode']=='maintenance' and snap['target'] is None and snap['training_owners']==0 and snap['training_intents']==0,'workload state drift')
            require(snap['gateway']=={'admitting':False,'active':0,'drained':True},'gateway not drained')
            kuma=self.r.reader.kuma_fresh(row['service'],row['kuma'])
            require(authority()==proof,'recovery authority changed')
            new=row if release is not None else dict(row,phase='Finalizing',terminal=proof[1],receipt=proof[2]);self.r.journal.replace(row,new)
            # No normal controller/worker admission listeners exist in recovery-only mode.
            # Persist original snapshots before removing fence; failures retain journal.
            for n,b in self.r.boundaries.items():b.restore(row['boundaries'][n])
            require(all(b.snapshot()==row['boundaries'][n] for n,b in self.r.boundaries.items()),'restoration mismatch')
            require(authority()==proof,'recovery authority changed during restoration')
            require(protection(records,row,proof,self.r.clock)==(guard,release),'release protection changed')
            if release is None:return pending(self.r.journal,new,proof,guard,baseline,kuma)
            require(row['prepared_baseline']==(digest(baseline) if baseline is not None else None),'prepared baseline changed')
            result={'transaction':transaction,'phase':'Released','receipt_sha256':proof[2],'kuma_evidence_sha256':kuma,'recovery_generation':self.r.generation,'mutation_authorized':False}
            if baseline is not None:result['baseline_sha256']=digest(baseline)
            self.r.journal.finish(new,result,baseline=baseline)
            return result

class RecoveryEndpoint(Endpoint):
    def __init__(self,reader,journal,boundaries):
        super().__init__(reader)
        self.reservations=Reservations(journal,None,boundaries,reader,self.generation)
        self.completion=RestartRecovery(self.reservations)
    def dispatch(self,sid,r):
        if sid!='S-1-5-18':raise PermissionError('SYSTEM only')
        if r=={'action':'capabilities'}:return {'schema':2,'generation':self.generation,'recovery_only':True,'operations':['reservation-status','reconcile','recover-rollback','recover-candidate','status'],'mutation_authorized':False}
        if not isinstance(r,dict) or r.get('action') not in ('reservation-status','reconcile','recover-rollback','recover-candidate','status'):raise PermissionError('recovery-only endpoint')
        if r['action']=='recover-rollback':r=dict(r,action='finalize-rollback')
        if r['action']=='recover-candidate':r=dict(r,action='finalize-candidate')
        return super().dispatch(sid,r)

def serve_recovery(state,gate,config,gateway,journal,pipe_factory):
    from boundaries import Boundary
    from wud_evidence import Evidence
    paths={n:state/(n+'.db') for n in ('photoprism','hevc','whisper')}
    require(all(p.is_file() for p in paths.values()),'missing boundary database')
    boundaries={n:Boundary(p) for n,p in paths.items()}
    for b in boundaries.values():b.pause()
    endpoint=RecoveryEndpoint(Evidence(state,gate,config,gateway),journal,boundaries)
    pipe=pipe_factory('AWAC-WUD-Reservation-v2',['S-1-5-18'],endpoint.dispatch)
    try:
        pipe.start()
        # Keep status available after completion so WUD can retrieve the result.
        completed_at=None
        while True:
            if pipe.failure or not pipe.thread.is_alive():raise RuntimeError('recovery listener failure')
            if not journal.active():
                if completed_at is None:completed_at=time.monotonic()
                if time.monotonic()-completed_at>=30:return
            time.sleep(.25)
    finally:pipe.close()
