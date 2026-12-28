from wud_release import protection,pending,response
"""Receipt-gated completion of existing AWAC reservations.
WUD owns mutation, breaker, receipt, and authorization. This module only
restores the controller's pre-reservation boundary state after verification.
A failed check leaves the durable fence in place. No deployment is enabled.
"""
import secrets,time
from wud_schema2 import Records,require,fields,digest,sha
from wud_lock_delegation import check_delegation,WindowsLockProbe

class Completion:
    def __init__(self,reservations,probe=None):
        self.r=reservations;self.probe=probe or WindowsLockProbe()
    def bound(self,transaction,fence):
        row=self.r.journal.read()
        require(row is not None and row['transaction']==transaction and secrets.compare_digest(row['fence'],fence),'reservation binding')
        return row
    def records(self):return Records(self.r.reader.wud,self.r.clock)
    def locks(self,transaction,fence):
        row=self.bound(transaction,fence)
        self.r.validate(transaction,fence)
        h=check_delegation(self.records(),row,self.probe,self.r.clock)
        return {'transaction':transaction,'lock_evidence_sha256':h,'mutation_authorized':False}
    def drain(self,transaction,fence):
        # Existing protected backend transport, not a public API call.
        from private_ollama import PrivateOllama
        with self.r.lock:
            row=self.bound(transaction,fence);self.r.validate(transaction,fence)
            def drained():return self.r.host.bridge.client.command('status')=={'admitting':False,'active':0,'drained':True}
            require(drained(),'gateway not drained')
            snapshot=self.r.reader.snapshot(row['service'])
            require(snapshot['training_owners']==0 and snapshot['training_intents']==0 and snapshot['mode']=='maintenance' and snapshot['target'] is None,'training or transition active')
            require(all(x.paused() for x in self.r.boundaries.values()),'producer drain incomplete')
            backend=PrivateOllama(drained,runner=self.r.reader.runner)
            require(not backend.inventory(),'Ollama residency remains; maintenance unload required')
            return {'transaction':transaction,'drained':True,'mutation_authorized':False}
    def finalize_candidate(self,transaction,fence):
        return self.finalize(transaction,fence,candidate_route=True)
    def finalize(self,transaction,fence,*,candidate_route=False):
        # Candidate verification does not grant new mutation authority.
        with self.r.lock:
            historical=self.r.journal.completed(transaction)
            if historical is not None:
                return dict(historical,historical=True,mutation_authorized=False)
            row=self.bound(transaction,fence)
            require(row['generation']==self.r.generation and row['phase'] in ('Reserved','Finalizing','RestoredPendingRelease'),'reconciliation required')
            records=self.records()
            def authority():
                approval,ah=records.approval(row['service'],row['generation'],transaction,allow_expired=True)
                require(ah==row['approval'] and digest(approval['candidate'])==row['candidate'],'approval drift')
                attempt,th=records.attempt(approval,ah,fence)
                require(attempt['phase']=='TerminalReceiptCommitted' and attempt['baseline']==row['baseline'],'attempt not committed')
                terminal,rh=records.terminal(attempt,th)
                require(terminal['outcome']==('Healthy' if candidate_route else 'RollbackHealthy'),'terminal outcome mismatch')
                f,fh=records.read('awac-finalize-v2.json','wud-awac-finalize-v2')
                fields(f,'schema transaction service generation approval candidate fence terminal receipt verification issued expires')
                require(type(f['schema']) is int and f['schema']==2,'finalization schema')
                for k in ('transaction','service','generation','approval','candidate','fence'):require(f[k]==row[k],'finalization binding')
                require(f['terminal']==rh and f['receipt']==terminal['receipt_sha256'] and f['verification']==terminal['verification'],'receipt binding')
                require(type(f['issued']) is int and type(f['expires']) is int and f['issued']<=self.r.clock()<f['expires'] and 0<f['expires']-f['issued']<=300,'finalization expired')
                return fh,rh,terminal['receipt_sha256'],approval['candidate']
            proof=authority()
            guard,release=protection(records,row,proof,self.r.clock)
            if row['phase']=='RestoredPendingRelease' and release is None:return response(row)
            baseline=None
            if candidate_route:
                from wud_baseline import transition
                baseline=transition(self.r.reader,row,proof[3],proof[2])
                snap=self.r.reader.snapshot(row['service'],candidate_image=baseline['image'])
                require(snap['container']['running'] and snap['backend_phase']=='Deployed' and snap['image']['id']=='sha256:'+baseline['image'],'candidate workload not healthy')
            else:
                require(digest(self.r.reader.strict(row['service']))==row['baseline'],'rollback baseline drift')
                snap=self.r.reader.snapshot(row['service'])
            kuma=self.r.reader.kuma_fresh(row['service'],row['kuma'])
            require(snap['mode']=='maintenance' and snap['target'] is None and snap['training_owners']==0 and snap['training_intents']==0,'workload state drift')
            require(snap['gateway']=={'admitting':False,'active':0,'drained':True},'gateway not drained')
            if row['phase'] in ('Finalizing','RestoredPendingRelease'):
                for b in self.r.boundaries.values():b.pause()
            require(all(b.paused() for b in self.r.boundaries.values()),'producer drain incomplete')
            with self.r.host.lock,self.r.admission_lock:
                require(authority()==proof,'terminal evidence changed')
                new=row if release is not None else dict(row,phase='Finalizing',terminal=proof[1],receipt=proof[2]);self.r.journal.replace(row,new)
                for name,b in self.r.boundaries.items():b.restore(row['boundaries'][name])
                require(all(b.snapshot()==row['boundaries'][name] for name,b in self.r.boundaries.items()),'restoration mismatch')
                require(authority()==proof,'terminal evidence changed during restoration')
                require(protection(records,row,proof,self.r.clock)==(guard,release),'release protection changed')
                if release is None:return pending(self.r.journal,new,proof,guard,baseline,kuma)
                require(row['prepared_baseline']==(digest(baseline) if baseline is not None else None),'prepared baseline changed')
                result={'transaction':transaction,'phase':'Released','receipt_sha256':proof[2],'kuma_evidence_sha256':kuma,'mutation_authorized':False}
                if baseline is not None:result['baseline_sha256']=digest(baseline)
                self.r.journal.finish(new,result,baseline=baseline)
            return result
