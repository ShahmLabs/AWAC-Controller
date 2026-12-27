"""Offline controller experiment. Only the bundled simulated adapter is supported."""
import sqlite3
import json
import hashlib
import secrets
import hmac
from contextlib import contextmanager
from pathlib import Path

class Fixture:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute('CREATE TABLE IF NOT EXISTS fixture (id INTEGER PRIMARY KEY, data TEXT)')
        self.db.execute('INSERT OR IGNORE INTO fixture VALUES (1,?)', (json.dumps(dict(blocked=False, loaded=True, gpu_idle=True, tasks=dict(residency=True, readiness=True, legacy=False))),))
        self.fail_after = None
        self.crash_after = None
    def read(self):
        return json.loads(self.db.execute('SELECT data FROM fixture WHERE id=1').fetchone()[0])
    def change(self, key, value):
        data = self.read(); data[key] = value
        self.db.execute('UPDATE fixture SET data=? WHERE id=1', (json.dumps(data),))
        if self.crash_after == key:
            import os
            os._exit(77)
        if self.fail_after == key:
            self.fail_after = None
            raise RuntimeError('Injected interruption after '+key)

class Controller:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=1)
        self.lock = sqlite3.connect(str(path)+'.lock', isolation_level=None, timeout=1)
        self.db.execute('CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, data TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, event TEXT, data TEXT)')
        self.db.execute('INSERT OR IGNORE INTO state VALUES (1,?)', (json.dumps(dict(mode='normal', target=None, snapshot=None, owner=None)),))
    @contextmanager
    def exclusive(self):
        self.lock.execute('BEGIN IMMEDIATE')
        try: yield
        finally: self.lock.execute('ROLLBACK')
    def status(self):
        return json.loads(self.db.execute('SELECT data FROM state WHERE id=1').fetchone()[0])
    def record(self, event, state):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            payload=json.dumps(state)
            self.db.execute('UPDATE state SET data=? WHERE id=1',(payload,))
            self.db.execute('INSERT INTO journal(event,data) VALUES (?,?)',(event,payload))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise
    def permits_inference(self, f):
        s=self.status()
        return s['mode']=='normal' and s['target'] is None and not f.read()['blocked']
    def transition(self, target, f):
        if target not in ('normal','maintenance'): raise ValueError('Invalid target')
        with self.exclusive():
            s=self.status()
            if s['mode']=='fault' or s['target'] is not None or s['owner']: raise RuntimeError('Recovery or lease active')
            if s['mode']==target: return
            if target=='maintenance': s['snapshot']=f.read()['tasks']
            s['target']=target
            self.record('intent',s)
            self._apply(s,f)
    def reconcile(self,f):
        with self.exclusive():
            s=self.status()
            if s['target'] is not None: self._apply(s,f)
            elif s['mode'] in ('maintenance','training'):
                d=f.read()
                if not d['blocked'] or d['loaded'] or any(d['tasks'].values()):
                    self.record('drift',dict(s,mode='fault'))
                    f.change('blocked',True)
                    raise RuntimeError('Maintenance drift: manual reconciliation required')
    def _step(self,s,f,key,value):
        self.record('before:'+key,s)
        f.change(key,value)
        if f.read()[key]!=value: raise RuntimeError('Readback mismatch')
        self.record('after:'+key,s)
    def _apply(self,s,f):
        if s['snapshot'] is None: raise RuntimeError('Missing snapshot')
        self._step(s,f,'blocked',True)
        if s['target']=='maintenance':
            self._step(s,f,'tasks',dict.fromkeys(s['snapshot'],False))
            self._step(s,f,'loaded',False)
        else:
            # In the fixture there are no autonomous clients. Production needs a separate readiness barrier.
            self._step(s,f,'tasks',s['snapshot'])
            self._step(s,f,'blocked',False)
        s['mode']=s['target']; s['target']=None
        if s['mode']=='normal': s['snapshot']=None
        self.record('commit',s)
    def acquire(self,owner,f):
        with self.exclusive():
            s=self.status(); d=f.read()
            if not owner or s['mode']!='maintenance' or s['target'] or s['owner'] or not d['gpu_idle'] or not d['blocked'] or d['loaded'] or any(d['tasks'].values()): raise RuntimeError('Lease denied')
            token=secrets.token_urlsafe(32)
            s['owner']=owner; s['lease_digest']=hashlib.sha256(token.encode()).hexdigest(); s['mode']='training'; self.record('lease',s)
            return token
    def release(self,owner,f,token=None):
        with self.exclusive():
            s=self.status()
            if not owner or s['owner']!=owner or not isinstance(token,str) or not hmac.compare_digest(s.get('lease_digest',''),hashlib.sha256(token.encode()).hexdigest()) or not f.read()['gpu_idle']: raise RuntimeError('Release denied')
            s['owner']=None; s.pop('lease_digest',None); s['mode']='maintenance'; self.record('release',s)
    def close(self):
        self.db.close(); self.lock.close()
