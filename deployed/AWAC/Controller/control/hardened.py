"""Isolated startup barrier and dependency policy. No production adapters."""
import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Protocol
from awac import Controller

class Adapter(Protocol):
    def read(self): ...
    def change(self, key, value): ...

@dataclass(frozen=True)
class Principal:
    # Must be supplied by a trusted transport, never deserialized from client input.
    identity: str

class LabService:
    def __init__(self, controller: Controller, adapter: Adapter, registry: bytes, expected_hash: str, operators, trainers):
        self.c, self.f = controller, adapter
        self.lock = threading.RLock()
        self.ready = False
        self.operators, self.trainers = frozenset(operators), frozenset(trainers)
        if hashlib.sha256(registry).hexdigest() != expected_hash:
            raise ValueError('Registry integrity failure')
        entries = json.loads(registry)
        if not isinstance(entries, dict) or not entries or any(type(v) is not bool for v in entries.values()):
            raise ValueError('Invalid registry')
        self.keys = frozenset(entries)
    def _check(self):
        if frozenset(self.f.read()['tasks']) != self.keys:
            raise RuntimeError('Dependency registry drift')
    def startup(self):
        with self.lock:
            self.ready = False
            self._check()
            self.c.reconcile(self.f)
            s = self.c.status()
            if s['mode'] == 'fault' or s['target'] is not None:
                raise RuntimeError('Unresolved controller state')
            if s['mode'] == 'normal' and not self.c.permits_inference(self.f):
                raise RuntimeError('Normal state inconsistent')
            self.ready = True
    def permits(self):
        with self.lock:
            try:
                self._check()
                return self.ready and self.c.permits_inference(self.f)
            except Exception:
                self.ready = False
                return False
    def invoke(self, principal, action, token=None):
        with self.lock:
            identity = principal.identity if isinstance(principal, Principal) else None
            allowed = self.trainers if action in ('acquire','release') else self.operators
            if not identity or identity not in allowed:
                raise PermissionError('Denied')
            if not self.ready:
                raise RuntimeError('Startup reconciliation required')
            try:
                self._check()
                if action in ('normal','maintenance'):
                    return self.c.transition(action,self.f)
                if action == 'acquire':
                    return self.c.acquire(identity,self.f)
                if action == 'release':
                    return self.c.release(identity,self.f,token)
                raise ValueError('Unknown operation')
            except Exception:
                self.ready = False
                raise
