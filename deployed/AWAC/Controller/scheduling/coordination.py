"""Isolated orchestration candidate. Injected adapters only; no live endpoints.
Persistent intent precedes each mutation. Recovery repeats idempotent operations.
"""
import json
import sqlite3
from contextlib import contextmanager

class Coordination:
    def __init__(self, path, adapters, training_only=()):
        self.adapters = dict(adapters)
        self.training = frozenset(training_only)
        if not self.adapters or not self.training <= self.adapters.keys():
            raise ValueError('Invalid registry')
        self.db = sqlite3.connect(path, isolation_level=None, timeout=1)
        self.db.execute('CREATE TABLE IF NOT EXISTS coordination (id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0)')
        self.db.execute('INSERT OR IGNORE INTO coordination VALUES (1,?)', (json.dumps({'mode':'normal','target':None,'snapshots':{},'registry':list(self.adapters),'training':sorted(self.training)}),))
    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise
    def status(self):
        s=json.loads(self.db.execute('SELECT data FROM coordination WHERE id=1').fetchone()[0])
        if s['registry'] != list(self.adapters) or s['training'] != sorted(self.training):
            raise RuntimeError('Registry drift')
        return s
    def save(self,s):
        self.db.execute('UPDATE coordination SET data=? WHERE id=1',(json.dumps(s),))
    def request(self,target):
        if target not in ('normal','maintenance','training'): raise ValueError('Invalid mode')
        with self.transaction():
            s=self.status()
            if s['target'] is not None: raise RuntimeError('Recovery required')
            if s['mode']==target: return
            if {target,s['mode']}=={'normal','training'}: raise RuntimeError('Maintenance boundary required')
            desired=self.required(target)
            for name in desired:
                if name not in s['snapshots']:
                    s['snapshots'][name]=self.adapters[name].snapshot()
            s['target']=target
            self.save(s)
        self.recover()
    def required(self,mode):
        return [n for n in self.adapters if mode=='training' or (mode=='maintenance' and n not in self.training)]
    def recover(self):
        # Single controller instance required. Transaction serializes recovery attempts.
        with self.transaction():
            s=self.status()
            target=s['target']
            if target is None:
                for name in self.required(s['mode']):
                    if not self.adapters[name].paused(): raise RuntimeError('Committed pause drift')
                return
            desired=self.required(target)
            for name in desired:
                a=self.adapters[name]
                a.pause()
                if not a.paused(): raise RuntimeError('Pause verification failed: '+name)
            for name in reversed(list(self.adapters)):
                if name in s['snapshots'] and name not in desired:
                    a=self.adapters[name]
                    a.restore(s['snapshots'][name])
                    if a.snapshot()!=s['snapshots'][name]: raise RuntimeError('Restore verification failed: '+name)
                    del s['snapshots'][name]
            s['mode']=target
            s['target']=None
            self.save(s)
            self.db.execute('INSERT INTO events(payload) VALUES (?)',(json.dumps({'source':'AWAC','mode':target}),))
    def flush(self,submit):
        # At-least-once: transport must deduplicate event IDs if exact delivery matters.
        with self.transaction():
            for seq,payload in self.db.execute('SELECT seq,payload FROM events WHERE delivered=0 ORDER BY seq').fetchall():
                if submit(seq,json.loads(payload)) is not True: raise RuntimeError('Notification not acknowledged')
                self.db.execute('UPDATE events SET delivered=1 WHERE seq=?',(seq,))
    def close(self): self.db.close()

class KumaPause:
    """Existing, dedicated manual maintenance record only. No creation/deletion.
    Transport contract: read returns exact normalized record; set_active performs RPC.
    """
    def __init__(self,read,set_active,record_id,monitor_ids,title):
        self.read,self.set_active=read,set_active
        self.id,self.ids,self.title=record_id,frozenset(monitor_ids),title
        if type(record_id) is not int or record_id<=0 or not self.ids or any(type(i) is not int or i<=0 for i in self.ids) or not title: raise ValueError('Invalid maintenance scope')
    def snapshot(self):
        data=self.read(self.id)
        if data.get('id')!=self.id or data.get('title')!=self.title or data.get('strategy')!='manual' or frozenset(data.get('monitors',[]))!=self.ids or type(data.get('active')) is not bool:
            raise RuntimeError('Kuma maintenance scope drift')
        return data['active']
    def paused(self): return self.snapshot()
    def restore(self,value):
        if type(value) is not bool: raise ValueError('Invalid snapshot')
        if self.snapshot()!=value: self.set_active(self.id,value)
        if self.snapshot()!=value: raise RuntimeError('Kuma readback failed')
    def pause(self): self.restore(True)
