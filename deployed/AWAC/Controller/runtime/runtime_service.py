"""Runtime listener and durable notification delivery lifecycle.
Production activation remains deliberately outside this module.
"""
from contextlib import closing
import json
import sqlite3
import threading
from runtime_host import Host
from whisper_admission import Server

class Outbox:
    def __init__(self, path, submit):
        self.path, self.submit = path, submit
        self.lock = threading.Lock()
    def tick(self):
        # Do not hold a database write lock across a network request.
        with self.lock:
            with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
                rows = db.execute('SELECT seq,payload FROM events WHERE delivered=0 ORDER BY seq LIMIT 32').fetchall()
            for seq, payload in rows:
                if self.submit(seq, json.loads(payload)) is not True:
                    return False
                with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
                    db.execute('UPDATE events SET delivered=1 WHERE seq=? AND payload=?', (seq,payload))
            return True

class Runtime:
    def __init__(self, lock, factory, readers, boundary, key, address, outbox=None, interval=5):
        if interval <= 0: raise ValueError('Invalid interval')
        self.server = self.listener = self.host = self.delivery = None
        self.stop = threading.Event()
        self.outbox, self.interval = outbox, interval
        self.notification_ok = None
        def start():
            self.server = Server(boundary,key,address)
            return factory()
        try:
            self.host = Host(lock,start,readers)
            self.listener = threading.Thread(target=self.server.serve_forever,daemon=True)
            self.listener.start()
            if outbox is not None:
                self.delivery = threading.Thread(target=self._deliver,daemon=True)
                self.delivery.start()
        except BaseException:
            self._stop_listener()
            if self.host is not None: self.host.close()
            raise
    def _deliver(self):
        while not self.stop.is_set():
            try: self.notification_ok = self.outbox.tick()
            except Exception: self.notification_ok = False
            self.stop.wait(self.interval)
    def dispatch(self, identity, request):
        return self.host.dispatch(identity,request)
    def _stop_listener(self):
        if self.server is not None:
            if self.listener is not None and self.listener.is_alive():
                self.server.shutdown()
                self.listener.join()
            self.server.server_close()
            self.server = None
    def close(self):
        self.stop.set()
        if self.delivery is not None: self.delivery.join()
        try:
            if self.host is not None:
                # Keep the instance lock until listener shutdown is complete.
                self._stop_listener()
                self.host.close()
        finally: self._stop_listener()
