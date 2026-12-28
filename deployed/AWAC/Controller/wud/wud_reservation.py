"""Actual controller reservation fence. No Docker mutation or WUD lock acquisition.
The WUD transaction adapter must be independently approved before mutation can be enabled.
"""
import sqlite3, secrets, time, json, threading
from pathlib import Path
from contextlib import closing
from wud_schema2 import Records, require, identifier, sha, digest, fields

class Journal:
    def __init__(self,path):
        self.path=Path(path)
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE IF NOT EXISTS reservation (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS used (transaction_id TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE IF NOT EXISTS completed (transaction_id TEXT PRIMARY KEY, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS image_baseline (service TEXT PRIMARY KEY, body TEXT NOT NULL)')
    def read(self):
        with closing(sqlite3.connect(self.path,timeout=3)) as db:
            row=db.execute('SELECT body FROM reservation WHERE id=1').fetchone()
            return json.loads(row[0]) if row else None
    def reserve(self,body):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO used VALUES (?)',(body['transaction'],))
            db.execute('INSERT INTO reservation VALUES (1,?)',(json.dumps(body,sort_keys=True),))
    def replace(self,old,new):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            require(db.execute('UPDATE reservation SET body=? WHERE id=1 AND body=?',(json.dumps(new,sort_keys=True),json.dumps(old,sort_keys=True))).rowcount==1,'reservation changed')
    def clear(self,old):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            require(db.execute('DELETE FROM reservation WHERE id=1 AND body=?',(json.dumps(old,sort_keys=True),)).rowcount==1,'reservation changed')
    def finish(self,old,result,baseline=None):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO completed VALUES (?,?)',(old['transaction'],json.dumps(result,sort_keys=True)))
            if baseline is not None:
                require(baseline['service']==old['service'] and baseline['transaction']==old['transaction'] and baseline['receipt']==result['receipt_sha256'] and result.get('baseline_sha256')==digest(baseline) and result.get('phase')=='Released','baseline commit binding')
                db.execute('INSERT INTO image_baseline VALUES (?,?) ON CONFLICT(service) DO UPDATE SET body=excluded.body',(baseline['service'],json.dumps(baseline,sort_keys=True)))
            require(db.execute('DELETE FROM reservation WHERE id=1 AND body=?',(json.dumps(old,sort_keys=True),)).rowcount==1,'reservation changed')
    def completed(self,transaction):
        with closing(sqlite3.connect(self.path,timeout=3)) as db:
            row=db.execute('SELECT body FROM completed WHERE transaction_id=?',(transaction,)).fetchone()
            return json.loads(row[0]) if row else None
    def active(self):return self.read() is not None

class Reservations:
    def __init__(self,journal,host,boundaries,reader,generation,clock=time.time):
        self.journal,self.host,self.boundaries,self.reader,self.generation,self.clock=journal,host,boundaries,reader,generation,clock
        self.lock=threading.Lock();self.admission_lock=threading.RLock()
    def status(self):
        row=self.journal.read()
        if row is None:return {'phase':'Idle','mutation_authorized':False}
        return {'transaction':row['transaction'],'service':row['service'],'phase':row['phase'] if row['generation']==self.generation else 'RecoveryRequired','generation':self.generation,'mutation_authorized':False}
    def prepare(self,service,transaction):
        # Registry and topology probes are external and must occur outside the host mutex.
        with self.lock:
            records=Records(self.reader.wud,self.clock)
            a,ah=records.approval(service,self.generation,transaction)
            observation=self.reader.schema2(service,self.generation,transaction)
            require(observation['approval_sha256']==ah,'approval changed')
            require(observation['registry_identity'] is not None or observation['local_provenance_verified'] is True,'unverified candidate')
            require(not records.breaker()['present'],'WUD breaker active')
            strict=self.reader.strict(service)
            kuma=self.reader.kuma_baseline(service)
            with self.host.lock,self.admission_lock:
                require(not self.journal.active(),'reservation active')
                require(records.approval(service,self.generation,transaction)[1]==ah,'approval changed')
                require(not records.breaker()['present'],'WUD breaker active')
                b=self.host.bridge;s=b.u.status()
                require(b.ready and not b.r.fault and s['mode']=='maintenance' and s['target'] is None,'stable maintenance required')
                snapshots={n:x.snapshot() for n,x in self.boundaries.items()}
                row={'transaction':transaction,'service':service,'generation':self.generation,'approval':ah,'candidate':digest(a['candidate']),'baseline':digest(strict),'expires':a['expires'],'phase':'Closing','fence':secrets.token_hex(32),'boundaries':snapshots,'kuma':kuma}
                self.journal.reserve(row)
                # All entry paths are fenced by the persisted record. Existing tickets can leave.
                for boundary in self.boundaries.values():boundary.pause()
            # Never wait for a drain while holding controller lock.
            end=time.monotonic()+30
            while not all(x.paused() for x in self.boundaries.values()):
                if time.monotonic()>=end:raise TimeoutError('Reservation drain incomplete; fence retained')
                time.sleep(.1)
            remote=b.client.command('status')
            require(remote=={'admitting':False,'active':0,'drained':True},'gateway not drained')
            require(records.approval(service,self.generation,transaction)[1]==ah,'approval changed')
            require(not records.breaker()['present'],'WUD breaker active')
            new=dict(row,phase='Reserved');self.journal.replace(row,new)
            return {'transaction':transaction,'phase':'Reserved','fence':new['fence'],'mutation_authorized':False}
    def cancel(self,transaction,fence):
        # Only unused reservations. This build never grants a mutation capability.
        # Cancellation authority is a separate signed WUD record, not a caller flag.
        with self.lock:
            row=self.journal.read()
            require(row is not None and row['transaction']==transaction and secrets.compare_digest(row['fence'],fence),'reservation binding')
            require(row['generation']==self.generation and row['phase'] in ('Closing','Reserved','Canceling'),'recovery required')
            records=Records(self.reader.wud,self.clock)
            def authority():
                c,h=records.read('awac-cancel-v2.json','wud-awac-cancel-v2')
                fields(c,'schema transaction service generation approval candidate fence baseline issued expires outcome')
                require(type(c['schema']) is int and c['schema']==2 and c['outcome']=='CanceledNoMutation','cancel route')
                for k in ('transaction','service','generation','approval','candidate','fence','baseline'):require(c[k]==row[k],'cancel binding')
                require(type(c['issued']) is int and type(c['expires']) is int and c['issued']<=self.clock()<c['expires'] and 0<c['expires']-c['issued']<=300,'cancel expired')
                require(not records.breaker()['present'],'WUD breaker active')
                # A separate WUD attempt must not exist for this reservation. An unrelated
                # stale attempt also blocks cancellation until WUD reconciles it.
                try:(records.root/'awac-attempt-v2.json').lstat()
                except FileNotFoundError:pass
                else:raise ValueError('WUD attempt exists')
                return h
            h=authority()
            require(digest(self.reader.strict(row['service']))==row['baseline'],'baseline drift')
            if row['phase']=='Canceling':
                for b in self.boundaries.values():b.pause()
            require(all(x.paused() for x in self.boundaries.values()),'producer tickets remain')
            require(self.host.bridge.client.command('status')=={'admitting':False,'active':0,'drained':True},'gateway not drained')
            with self.host.lock,self.admission_lock:
                require(authority()==h,'cancel authority changed')
                require(self.host.bridge.u.status()['mode']=='maintenance','maintenance drift')
                new=dict(row,phase='Canceling');self.journal.replace(row,new)
                # Entry remains fenced until each saved boundary is restored and the
                # durable reservation is removed. A crash leaves an unresolved fence.
                for n,b in self.boundaries.items():b.restore(row['boundaries'][n])
                self.journal.clear(new)
            return {'transaction':transaction,'phase':'Canceled','mutation_authorized':False}
    def validate(self,transaction,fence):
        row=self.journal.read()
        require(row is not None and row['transaction']==transaction and secrets.compare_digest(row['fence'],fence),'reservation binding')
        require(row['generation']==self.generation and row['phase']=='Reserved' and self.clock()<row['expires'],'reservation not current')
        records=Records(self.reader.wud,self.clock)
        a,ah=records.approval(row['service'],self.generation,transaction)
        require(ah==row['approval'] and digest(a['candidate'])==row['candidate'],'approval drift')
        require(not records.breaker()['present'] and all(x.paused() for x in self.boundaries.values()),'fence not verified')
        require(self.host.bridge.client.command('status')=={'admitting':False,'active':0,'drained':True},'gateway not drained')
        return {'transaction':transaction,'phase':'Reserved','reservation_current':True,'mutation_authorized':False}

class FencedBoundary:
    """Whisper's authenticated HTTP admission uses this same durable fence."""
    def __init__(self,boundary,journal,lock):self.boundary,self.journal,self.lock=boundary,journal,lock
    def enter(self,producer):
        with self.lock:
            if self.journal.active():raise PermissionError('WUD reservation active')
            return self.boundary.enter(producer)
    def leave(self,token,producer):return self.boundary.leave(token,producer)
