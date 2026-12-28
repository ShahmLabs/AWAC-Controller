"""Durable maintenance-only image change transaction.
Transport must pin old/new images and verify topology before reporting success.
Interrupted transactions require explicit reconciliation, never automatic reopening.
"""
from contextlib import closing
import sqlite3, re
class UpdateTransaction:
    def __init__(self,path,mode,drained,current,replace,verify):
        self.path=path; self.mode=mode; self.drained=drained; self.current=current; self.replace=replace; self.verify=verify
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS update_intent(id INTEGER PRIMARY KEY CHECK(id=1), old TEXT NOT NULL, new TEXT NOT NULL)')
    def guard(self):
        if self.mode()!='maintenance' or self.drained() is not True: raise RuntimeError('Maintenance and drain required')
    def pending(self):
        with closing(sqlite3.connect(self.path)) as db: return db.execute('SELECT old,new FROM update_intent WHERE id=1').fetchone()
    @staticmethod
    def image(value):
        if not isinstance(value,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',value): raise ValueError('Immutable image identity required')
        return value
    def apply(self,new):
        self.guard(); new=self.image(new); old=self.image(self.current())
        if old==new: raise ValueError('Image unchanged')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO update_intent VALUES(1,?,?)',(old,new))
        self.guard(); self.replace(new); self.guard()
        if self.current()!=new or self.verify(new) is not True: raise RuntimeError('Update unverified; explicit rollback required')
        self.finish(old,new)
    def finish(self,old,new):
        with closing(sqlite3.connect(self.path)) as db, db:
            if db.execute('DELETE FROM update_intent WHERE id=1 AND old=? AND new=?',(old,new)).rowcount!=1: raise RuntimeError('Update intent drift')
    def rollback(self):
        self.guard(); row=self.pending()
        if not row: raise RuntimeError('No pending update')
        old,new=row
        if self.current() not in row: raise RuntimeError('Unknown image; manual reconciliation required')
        # The canonical file may already have changed while the old container remains.
        self.replace(old)
        self.guard()
        if self.current()!=old or self.verify(old) is not True: raise RuntimeError('Rollback unverified')
        self.finish(old,new)
