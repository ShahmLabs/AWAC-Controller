"""Production task admission and GPU evidence primitives. No implicit deployment.
Task disabling prevents future scheduler starts, not direct launches or detached workers.
A separate verified workload boundary is mandatory before claiming GPU ownership.
"""
import os, subprocess, time, csv, io, re
from transports import WindowsTasks
from adapters import GpuEvidence

MAINTENANCE_TASKS = ('Custom - Ollama - 4B Residency Guard', 'Custom - Ollama - Inference Readiness', 'Custom - PhotoPrism AI - Metadata & Naming')
TRAINING_TASKS = ('Custom - Media - HEVC Unattended Coordinator', 'Custom - Media - HEVC Validation Worker', 'Custom - Nextcloud Media - One-Way HEVC')
ALLOWED = frozenset(MAINTENANCE_TASKS + TRAINING_TASKS)

class ProductionTasks(WindowsTasks):
    def __init__(self, names, runner=subprocess.run):
        super().__init__(runner)
        self.names=tuple(names)
        if not self.names or len(set(self.names)) != len(self.names) or not set(self.names)<=ALLOWED:
            raise ValueError('Invalid production task scope')
    def evidence(self,name):
        if name not in self.names: raise PermissionError('Task outside scope')
        return self.read('\\',name)
    def snapshot(self):
        return {name:self.evidence(name)['enabled'] for name in self.names}
    def write(self,name,enabled):
        if name not in self.names or type(enabled) is not bool: raise PermissionError('Mutation denied')
        script=r'''$ErrorActionPreference='Stop'
$n=$env:AWAC_TASK_NAME
$t=@(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -ceq $n })
if ($t.Count -ne 1) { throw 'Task identity drift' }
if ($env:AWAC_TASK_ENABLED -eq 'true') { Enable-ScheduledTask -InputObject $t[0] | Out-Null } else { Disable-ScheduledTask -InputObject $t[0] | Out-Null }
'''
        self.runner(['pwsh.exe','-NoProfile','-NonInteractive','-Command',script],env=dict(os.environ,AWAC_TASK_NAME=name,AWAC_TASK_ENABLED=str(enabled).lower()),capture_output=True,text=True,timeout=20,check=True)
        if self.evidence(name)['enabled'] is not enabled: raise RuntimeError('Task readback mismatch')
    def restore(self,snapshot):
        if set(snapshot)!=set(self.names) or any(type(v) is not bool for v in snapshot.values()): raise ValueError('Invalid snapshot')
        for name in self.names:
            if self.evidence(name)['enabled'] is not snapshot[name]: self.write(name,snapshot[name])
    def pause(self): self.restore(dict.fromkeys(self.names,False))
    def paused(self):
        return all((not x['enabled'] and x['state']=='Disabled') for x in (self.evidence(n) for n in self.names))

class WorkloadPause:
    """Close producer gate first, then disable launchers; never terminate work."""
    def __init__(self, tasks, boundary, quiescent, timeout=30, interval=.2):
        self.tasks,self.boundary,self.quiescent=tasks,boundary,quiescent
        self.timeout,self.interval=timeout,interval
    def snapshot(self): return {'tasks':self.tasks.snapshot(),'closed':self.boundary.snapshot()}
    def paused(self): return self.boundary.paused() and self.tasks.paused() and self.quiescent() is True
    def pause(self):
        self.boundary.pause()
        self.tasks.pause()
        deadline=time.monotonic()+self.timeout
        while not self.paused():
            if time.monotonic()>=deadline: raise TimeoutError('Workload drain incomplete')
            time.sleep(self.interval)
    def restore(self,snapshot):
        if set(snapshot)!={'tasks','closed'} or type(snapshot['closed']) is not bool: raise ValueError('Invalid snapshot')
        if not self.paused(): raise RuntimeError('Cannot restore unverified workload')
        self.boundary.restore(snapshot['closed'])
        self.tasks.restore(snapshot['tasks'])

class NvidiaProbe:
    def __init__(self, executable='nvidia-smi.exe', runner=subprocess.run): self.executable,self.runner=executable,runner
    def query(self,fields):
        return self.runner([self.executable,'--query-gpu='+fields,'--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=5,check=True).stdout
    def inventory(self):
        rows=list(csv.reader(io.StringIO(self.query('uuid,name,memory.total'))))
        if len(rows)!=1 or len(rows[0])!=3: raise RuntimeError('Expected exactly one GPU')
        uuid,name,total=map(str.strip,rows[0])
        if not re.fullmatch(r'GPU-[0-9a-fA-F-]+',uuid) or not total.isdigit(): raise RuntimeError('Invalid GPU identity')
        return {'uuid':uuid,'name':name,'total_mib':int(total)}
    def stable(self,uuid,max_used_mib):
        return GpuEvidence.stable(lambda:self.query('uuid,memory.used,utilization.gpu'),uuid,max_used_mib,count=3,interval=.5)

class TrainingEvidence:
    """Require independent proof of all producer boundaries AND GPU samples.
    WDDM utilization alone cannot prove exclusive ownership.
    """
    def __init__(self, boundaries, resident, gpu, uuid, max_used_mib):
        self.boundaries=tuple(boundaries)
        if not self.boundaries: raise ValueError('No boundaries configured')
        self.resident,self.gpu,self.uuid,self.max_used_mib=resident,gpu,uuid,max_used_mib
    def __call__(self):
        try:
            if self.max_used_mib is None: return False
            return all(b() is True for b in self.boundaries) and self.resident()==[] and self.gpu.stable(self.uuid,self.max_used_mib) is True and all(b() is True for b in self.boundaries) and self.resident()==[]
        except Exception: return False
