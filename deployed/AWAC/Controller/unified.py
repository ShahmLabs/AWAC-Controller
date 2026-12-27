"""Integrated laboratory coordinator. Injected adapters only, never production."""
import hashlib
import hmac
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from admission import Admission
from coordination import Coordination
from hardened import Principal

class Unified:
    def __init__(self, path, factory, training_only, gpu_idle, operators, trainers):
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.lock = threading.RLock()
        self.ready = False
        self.gpu_idle = gpu_idle
        self.roles = {'operator': frozenset(operators), 'trainer': frozenset(trainers)}
        self.gate = Admission(self.permits)
        try:
            self.pool.submit(self._init, path, factory, training_only).result()
        except BaseException:
            self.pool.shutdown()
            raise
    def _init(self, path, factory, training):
        self.c = Coordination(path, factory(), training)
        self.c.db.execute('CREATE TABLE IF NOT EXISTS ownership (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, digest TEXT NOT NULL)')
        self.c.db.execute("CREATE TABLE IF NOT EXISTS lease_intent (id INTEGER PRIMARY KEY CHECK(id=1), action TEXT NOT NULL CHECK(action IN ('acquire','release')))")
    def _intent(self):
        row = self.c.db.execute('SELECT action FROM lease_intent WHERE id=1').fetchone()
        return row[0] if row else None
    def _begin_intent(self, action):
        self.c.db.execute('INSERT INTO lease_intent VALUES(1,?)',(action,))
    def _finish_intent(self, owner=None, digest=None):
        with self.c.transaction():
            if owner is not None:
                self.c.db.execute('INSERT INTO ownership VALUES(1,?,?)',(owner,digest))
            elif self._intent()=='release':
                self.c.db.execute('DELETE FROM ownership WHERE id=1')
            self.c.db.execute('DELETE FROM lease_intent WHERE id=1')
    def _recover_intent(self):
        intent = self._intent()
        if intent is None:
            self.c.recover()
            return
        s = self.c.status()
        if s['mode'] not in ('maintenance','training') or s['target'] not in (None,'training','maintenance'):
            raise RuntimeError('Invalid lease intent state')
        if (intent=='release') != bool(self._lease()):
            raise RuntimeError('Invalid lease intent ownership')
        # Never restore suspended workloads without fresh inactivity evidence.
        if self.gpu_idle() is not True:
            raise RuntimeError('GPU busy during lease recovery')
        self.c.recover()
        if self.c.status()['mode']=='training':
            self.c.request('maintenance')
        if self.c.status()['mode']!='maintenance':
            raise RuntimeError('Lease recovery incomplete')
        self._finish_intent()
    def _call(self, fn, *args):
        return self.pool.submit(fn, *args).result()
    def _lease(self):
        return self.c.db.execute('SELECT owner,digest FROM ownership WHERE id=1').fetchone()
    def _consistent(self):
        s = self.c.status()
        lease = self._lease()
        if (s['mode']=='training') != bool(lease) or s['target'] is not None or self._intent() is not None:
            raise RuntimeError('Unresolved ownership or transition')
        self.c.recover()
        return s
    def permits(self):
        try:
            return self.ready and self._call(self._consistent)['mode']=='normal'
        except Exception:
            self.ready = False
            return False
    def startup(self):
        with self.lock:
            self.ready = False
            if not self.gate.drain(5): raise TimeoutError('Drain timeout')
            self._call(self._recover_intent)
            self._call(self._consistent)
            self.ready = True
            if self.permits(): self.gate.open()
    def _authorize(self, principal, role):
        if not isinstance(principal, Principal) or principal.identity not in self.roles[role]:
            raise PermissionError('Denied')
    def _action(self, principal, action, token):
        s = self._consistent()
        if action in ('normal','maintenance'):
            if self._lease(): raise RuntimeError('Active lease')
            self.c.request(action)
        elif action=='acquire':
            if s['mode']!='maintenance' or self._lease(): raise RuntimeError('Lease denied')
            self._begin_intent('acquire')
            self.c.request('training')
            if self.gpu_idle() is not True:
                self.c.request('maintenance')
                self._finish_intent()
                raise RuntimeError('GPU not idle')
            token = secrets.token_urlsafe(32)
            self._finish_intent(principal.identity,hashlib.sha256(token.encode()).hexdigest())
            return token
        elif action=='release':
            lease = self._lease()
            if s['mode']!='training' or not lease or lease[0]!=principal.identity or not isinstance(token,str) or not hmac.compare_digest(lease[1],hashlib.sha256(token.encode()).hexdigest()) or self.gpu_idle() is not True:
                raise RuntimeError('Release denied')
            self._begin_intent('release')
            self.c.request('maintenance')
            self._finish_intent()
    def invoke(self, principal, action, token=None, timeout=5):
        if action not in ('normal','maintenance','acquire','release'): raise ValueError('Unknown operation')
        self._authorize(principal, 'trainer' if action in ('acquire','release') else 'operator')
        with self.lock:
            if not self.ready: raise RuntimeError('Startup required')
            if not self.gate.drain(timeout):
                self.ready = False
                raise TimeoutError('Drain timeout')
            try:
                result = self._call(self._action,principal,action,token)
                if self.permits(): self.gate.open()
                return result
            except BaseException:
                self.ready = False
                raise
    def status(self): return self._call(self.c.status)
    def close(self):
        with self.lock:
            self.ready = False
            if not self.gate.drain(5): raise TimeoutError('Active requests remain')
            self._call(self.c.close)
            self.pool.shutdown()
