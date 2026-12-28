"""Cooperative interprocess exclusion. All writers must use the same protected
state directory and pre-provisioned lock file; never unlink or replace it.
Not a security boundary against administrators or legacy unpatched writers.
"""
import os
from pathlib import Path
from contextlib import contextmanager
from maintenance_journal import Journal

class MutationGate:
    def __init__(self, state):
        self.state = Path(state).resolve(strict=True)
        self.path = self.state / 'maintenance-writer.lock'

    @contextmanager
    def locked(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError('Protected maintenance lock missing or invalid')
        with self.path.open('r+b') as f:
            f.seek(0)
            if os.name == 'nt':
                import msvcrt
                try: msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as e: raise RuntimeError('Maintenance writer busy') from e
                try:
                    f.seek(0)
                    if f.read() != b'AWAC-MAINTENANCE-LOCK-V1\n':
                        raise RuntimeError('Invalid maintenance lock contents')
                    yield
                finally:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                try: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as e: raise RuntimeError('Maintenance writer busy') from e
                try:
                    f.seek(0)
                    if f.read() != b'AWAC-MAINTENANCE-LOCK-V1\n':
                        raise RuntimeError('Invalid maintenance lock contents')
                    yield
                finally: fcntl.flock(f, fcntl.LOCK_UN)

    def assert_controller_allowed(self, record):
        # Called only under the same interprocess lock as backend acquisition.
        for path in self.state.glob('maintenance-*.sqlite'):
            row = Journal(path, path.stem.removeprefix('maintenance-'), record).readback()
            if row is None or row['phase'] != 'Released':
                raise RuntimeError('Backend maintenance ownership unresolved')

    def controller(self, record, operation):
        with self.locked():
            self.assert_controller_allowed(record)
            return operation()
