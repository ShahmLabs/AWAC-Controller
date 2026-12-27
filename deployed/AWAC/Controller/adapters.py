"""Unwired adapter candidates. No live mutation is authorized by this module.
Injected transports must be supplied by the eventual protected service.
"""
import re
import csv
import io
import time

class Tasks:
    def __init__(self, read, write, names):
        self.read, self.write = read, write
        self.names = tuple(names)
        if not self.names or len(set(self.names)) != len(self.names):
            raise ValueError('Invalid task allowlist')
    def snapshot(self):
        result = {name: self.read(name) for name in self.names}
        if any(type(v) is not bool for v in result.values()):
            raise RuntimeError('Unknown task state')
        return result
    def restore(self, snapshot):
        if set(snapshot) != set(self.names) or any(type(v) is not bool for v in snapshot.values()):
            raise ValueError('Invalid snapshot')
        for name in self.names:
            if self.read(name) != snapshot[name]:
                self.write(name, snapshot[name])
            if self.read(name) is not snapshot[name]:
                raise RuntimeError('Task readback mismatch: '+name)
    def suspend(self):
        self.restore(dict.fromkeys(self.names, False))

class Ollama:
    def __init__(self, request): self.request = request
    def inventory(self):
        data = self.request('GET', '/api/ps', None)
        if not isinstance(data, dict) or not isinstance(data.get('models'), list):
            raise RuntimeError('Invalid residency response')
        names = []
        for model in data['models']:
            name = model.get('name') if isinstance(model, dict) else None
            if not isinstance(name,str) or not name or name in names:
                raise RuntimeError('Invalid model identity')
            names.append(name)
        return names
    def unload(self, allowed, timeout=10, interval=.1):
        names = self.inventory()
        if not set(names) <= set(allowed): raise RuntimeError('Unexpected resident model')
        for name in names:
            self.request('POST','/api/generate',{'model':name,'keep_alive':0,'stream':False})
        deadline = time.monotonic()+timeout
        while True:
            if not self.inventory(): return
            if time.monotonic() >= deadline: raise TimeoutError('Models still resident')
            time.sleep(interval)

class GpuEvidence:
    """Conservative evidence check, not a GPU ownership proof."""
    @staticmethod
    def idle(output, expected_uuid, max_used_mib):
        rows = list(csv.reader(io.StringIO(output)))
        if len(rows)!=1 or len(rows[0])!=3: return False
        uuid, used, utilization = [v.strip() for v in rows[0]]
        if uuid != expected_uuid or not re.fullmatch(r'\d+',used) or not re.fullmatch(r'\d+',utilization): return False
        return int(used)<=max_used_mib and int(utilization)==0
    @classmethod
    def stable(cls, sample, expected_uuid, max_used_mib, count=3, interval=.2):
        if count<3 or interval<=0 or max_used_mib<0: raise ValueError('Invalid sampling policy')
        for i in range(count):
            if not cls.idle(sample(),expected_uuid,max_used_mib): return False
            if i+1<count: time.sleep(interval)
        return True

class IdentityPolicy:
    """Accepts only an SID supplied by a trusted OS transport, not client JSON."""
    def __init__(self, operators, trainers):
        self.roles = {'operator':frozenset(operators),'trainer':frozenset(trainers)}
        for sid in self.roles['operator'] | self.roles['trainer']:
            if not re.fullmatch(r'S-1-\d+(?:-\d+)+',sid): raise ValueError('Invalid SID')
    def authorize(self, trusted_sid, role):
        if trusted_sid not in self.roles.get(role,()): raise PermissionError('Denied')
