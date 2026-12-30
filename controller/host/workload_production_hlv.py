"""AWAC GPU and training evidence. HLV manages workload transitions."""
import csv
import io
import re
import subprocess

from adapters import GpuEvidence
from coordination import MAINTENANCE_TASKS, TRAINING_TASKS, ProductionTasks, WorkloadPause


class NvidiaProbe:
    def __init__(self, executable='nvidia-smi.exe', runner=subprocess.run): self.executable,self.runner=executable,runner
    def query(self,fields):
        return self.runner([self.executable,'--query-gpu='+fields,'--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=5,check=True,creationflags=subprocess.CREATE_NO_WINDOW).stdout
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
