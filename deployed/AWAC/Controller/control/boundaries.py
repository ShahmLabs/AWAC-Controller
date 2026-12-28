"""Cooperative, durable workload admission. All producers must use this protocol.
No automatic expiry: a crashed producer requires independently verified cleanup.
"""
import sqlite3, uuid
from contextlib import contextmanager

class Boundary:
    def __init__(self, path):
        self.path = path
        with self.tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS gate (id INTEGER PRIMARY KEY CHECK(id=1), closed INTEGER NOT NULL CHECK(closed IN (0,1)))')
            db.execute('INSERT OR IGNORE INTO gate VALUES (1,1)')
            db.execute('CREATE TABLE IF NOT EXISTS tickets (token TEXT PRIMARY KEY, producer TEXT NOT NULL)')
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
    def snapshot(self):
        with self.tx() as db:
            return bool(db.execute('SELECT closed FROM gate WHERE id=1').fetchone()[0])
    def active(self):
        with self.tx() as db:
            return db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0]
    def pause(self):
        with self.tx() as db:
            db.execute('UPDATE gate SET closed=1 WHERE id=1')
    def paused(self):
        with self.tx() as db:
            return bool(db.execute('SELECT closed FROM gate WHERE id=1').fetchone()[0]) and not db.execute('SELECT 1 FROM tickets LIMIT 1').fetchone()
    def restore(self, value):
        if type(value) is not bool: raise ValueError('Invalid gate snapshot')
        with self.tx() as db:
            if not value and db.execute('SELECT 1 FROM tickets LIMIT 1').fetchone():
                raise RuntimeError('Outstanding workload tickets')
            db.execute('UPDATE gate SET closed=? WHERE id=1',(int(value),))
    def enter(self, producer):
        if not isinstance(producer,str) or not producer or len(producer)>128: raise ValueError('Invalid producer')
        with self.tx() as db:
            if db.execute('SELECT closed FROM gate WHERE id=1').fetchone()[0]: raise PermissionError('Workload admission closed')
            token=uuid.uuid4().hex
            db.execute('INSERT INTO tickets VALUES (?,?)',(token,producer))
            return token
    def leave(self, token, producer):
        with self.tx() as db:
            if db.execute('DELETE FROM tickets WHERE token=? AND producer=?',(token,producer)).rowcount!=1:
                raise PermissionError('Unknown workload ticket')
