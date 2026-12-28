"""Local durable ownership journal. Requires a trusted, ACL-protected directory
and caller-held backend transaction lock for the entire API lifecycle.
Schema 2 adds release intent and terminal release. No adoption of ambiguous acquisition.
"""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

SCHEMA = 'CREATE TABLE ownership (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tx TEXT NOT NULL, record INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN (\'AcquireIntent\',\'Acquired\',\'ReleaseIntent\',\'Released\')))'

BINDING = "CREATE TABLE binding (tx TEXT NOT NULL, record INTEGER NOT NULL)"

class Journal:
    def __init__(self, path, transaction, record):
        if type(transaction) is not str or str(UUID(transaction)) != transaction:
            raise ValueError('Invalid transaction')
        if type(record) is not int or record <= 0:
            raise ValueError('Invalid record')
        self.path = Path(path).absolute()
        self.transaction = transaction
        self.record = record
        if not self.path.parent.is_dir() or self.path.is_symlink():
            raise ValueError('Invalid journal location')

    @classmethod
    def initialize(cls, path, transaction, record):
        j = cls(path, transaction, record)
        # Exclusive creation: never silently replace or recreate an existing journal.
        with j.path.open('xb'):
            pass
        with j._connection() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute(SCHEMA)
            c.execute(BINDING)
            c.execute("INSERT INTO binding VALUES (?,?)",(transaction,record))
            c.execute('PRAGMA user_version=2')
            c.commit()
        return j

    @contextmanager
    def _connection(self):
        c = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, timeout=5, isolation_level=None)
        try:
            if c.execute('PRAGMA journal_mode').fetchone()[0] != 'delete':
                raise RuntimeError('Unexpected journal mode')
            c.execute('PRAGMA synchronous=EXTRA')
            if c.execute('PRAGMA synchronous').fetchone()[0] != 3:
                raise RuntimeError('Durability setting rejected')
            yield c
        finally:
            c.close()

    def _read(self, c):
        if c.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise RuntimeError('Journal integrity failure')
        if c.execute('PRAGMA user_version').fetchone() != (2,):
            raise RuntimeError('Unknown journal version')
        if sorted(c.execute("SELECT sql FROM sqlite_master WHERE type='table'").fetchall()) != sorted([(SCHEMA,),(BINDING,)]):
            raise RuntimeError('Journal schema mismatch')
        if c.execute("SELECT tx,record FROM binding").fetchall() != [(self.transaction,self.record)]:
            raise RuntimeError("Journal binding mismatch")
        rows = c.execute('SELECT singleton,tx,record,phase FROM ownership').fetchall()
        if not rows:
            return None
        if len(rows)!=1 or rows[0][:3] != (1,self.transaction,self.record) or rows[0][3] not in ('AcquireIntent','Acquired','ReleaseIntent','Released'):
            raise RuntimeError('Conflicting ownership or invalid journal')
        return self._row(rows[0][3])

    def _row(self, phase):
        return dict(transaction=self.transaction,record=self.record,monitor=86,original_active=False,phase=phase)

    def readback(self):
        with self._connection() as c:
            c.execute('BEGIN')
            return self._read(c)

    def persist(self, row):
        if not isinstance(row,dict) or row.get('phase') not in ('AcquireIntent','Acquired','ReleaseIntent','Released'):
            raise ValueError('Invalid ownership row')
        expected=self._row(row['phase'])
        if row.keys()!=expected.keys() or any(type(row[k]) is not type(v) or row[k]!=v for k,v in expected.items()):
            raise ValueError('Invalid ownership identity')
        with self._connection() as c:
            c.execute('BEGIN IMMEDIATE')
            previous=self._read(c)
            if row['phase']=='AcquireIntent' and previous is None:
                c.execute('INSERT INTO ownership VALUES (1,?,?,?)',(self.transaction,self.record,row['phase']))
            elif previous is not None and (previous['phase'],row['phase']) in (('AcquireIntent','Acquired'),('Acquired','ReleaseIntent'),('ReleaseIntent','Released')):
                c.execute('UPDATE ownership SET phase=? WHERE singleton=1',(row['phase'],))
            else:
                raise RuntimeError('Illegal ownership transition')
            c.commit()
