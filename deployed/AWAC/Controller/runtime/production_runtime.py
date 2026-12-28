"""Composition of production adapters; staging does not activate it.
Caller must verify deployed topology, ACLs, worker hooks and initial quiescence.
"""
from pathlib import Path
from boundaries import Boundary
from workload_production import ProductionTasks, MAINTENANCE_TASKS, TRAINING_TASKS, WorkloadPause, NvidiaProbe, TrainingEvidence
from whisper_residency import WhisperResidency
from private_ollama import PrivateOllama
from monitoring_production import KumaTransport, ServiceAPI
from renewal import Client
from bridge import Bridge
from unified import Unified
from whisper_admission import keyfile

class UnloadOnly:
    """Restoration never reloads a model. The residency guard does that later."""
    def __init__(self, backend, allowed):
        self.backend, self.allowed = backend, tuple(allowed)
    def snapshot(self): return None
    def paused(self): return self.backend.inventory() == []
    def pause(self):
        self.backend.unload(self.allowed)
        if not self.paused(): raise RuntimeError('Ollama still resident')
    def restore(self, value):
        if value is not None: raise ValueError('Invalid unload snapshot')
        if not self.paused(): raise RuntimeError('Unexpected Ollama residency')

class DrainedBoundary:
    def __init__(self, boundary, timeout=30): self.boundary,self.timeout=boundary,timeout
    def snapshot(self): return self.boundary.snapshot()
    def paused(self): return self.boundary.paused()
    def pause(self):
        import time
        self.boundary.pause()
        deadline=time.monotonic()+self.timeout
        while not self.paused():
            if time.monotonic()>=deadline: raise TimeoutError('Outstanding producer tickets')
            time.sleep(.1)
    def restore(self, value): self.boundary.restore(value)

class Registry:
    def __init__(self, photo, hevc, whisper, maintenance_tasks, training_tasks, kuma, ollama, residency, gpu, uuid, max_used_mib, allowed, timeout=30):
        # Close boundaries before stopping producers; reverse order restores
        # worker residency before reopening its gate. No model autoload.
        self.adapters={
            'kuma':kuma,
            'photo':WorkloadPause(maintenance_tasks,photo,lambda:True,timeout=timeout),
            'ollama':UnloadOnly(ollama,allowed),
            'hevc':WorkloadPause(training_tasks,hevc,lambda:True,timeout=timeout),
            'whisper_gate':DrainedBoundary(whisper,timeout),
            'whisper_worker':residency,
        }
        self.training=('hevc','whisper_gate','whisper_worker')
        self.idle=TrainingEvidence([a.paused for a in self.adapters.values()],ollama.inventory,gpu,uuid,max_used_mib)
    def coordinator(self,path,operators,trainers):
        return Unified(path,lambda:self.adapters,self.training,self.idle,operators,trainers)

def compose(root, config, gateway_key, whisper_key, *, verified):
    """Build actual adapters only after an external verified deployment gate.
    No install, credential provisioning, task registration or activation here.
    """
    if verified is not True: raise PermissionError('Deployment gate not verified')
    root=Path(root)
    required={'operators','trainers','gpu_uuid','max_used_mib','kuma_record','whisper_project','whisper_network','allowed_models'}
    if set(config)!=required: raise ValueError('Invalid runtime configuration')
    if config['max_used_mib'] is not None and (type(config['max_used_mib']) is not int or not 0<=config['max_used_mib']<24576): raise ValueError('Explicit GPU threshold required')
    for name in ('photoprism.db','hevc.db','whisper.db'):
        if not (root/name).is_file(): raise RuntimeError('Boundary not provisioned: '+name)
    photo,hevc,whisper=[Boundary(root/name) for name in ('photoprism.db','hevc.db','whisper.db')]
    client=Client(('127.0.0.1',11435),keyfile(gateway_key))
    def drained():
        s=client.command('status'); return not s['admitting'] and s['drained'] and s['active']==0
    gpu=NvidiaProbe(); inventory=gpu.inventory()
    if inventory['uuid']!=config['gpu_uuid'] or inventory['total_mib']!=24576: raise RuntimeError('GPU identity drift')
    registry=Registry(photo,hevc,whisper,ProductionTasks(MAINTENANCE_TASKS),ProductionTasks(TRAINING_TASKS),KumaTransport(root/'credentials.dpapi').scoped(config['kuma_record']),PrivateOllama(drained),WhisperResidency(whisper,config['whisper_project'],config['whisper_network']),gpu,config['gpu_uuid'],config['max_used_mib'],config['allowed_models'])
    def factory(): return Bridge(registry.coordinator(root/'controller.db',config['operators'],config['trainers']),client)
    return factory, whisper, keyfile(whisper_key), ServiceAPI(root/'credentials.dpapi')
