"""Serialize remote gateway drain with persistent coordinator operations.
Only use with a trusted, authenticated client. No production installation.
"""
import threading
import time
from renewal import Renewal

class Bridge:
    def __init__(self, coordinator, client, interval=2, duration=8):
        self.u = coordinator
        self.client = client
        self.lock = threading.RLock()
        self.r = Renewal(client, coordinator.permits, interval, duration)
        self.ready = False
        self.r.start()

    def _drain(self, timeout):
        self.ready = False
        end = time.monotonic() + timeout
        drained = self.r.close()
        while not drained:
            if time.monotonic() >= end:
                raise TimeoutError('Remote gateway drain incomplete')
            time.sleep(min(.05, max(0,end-time.monotonic())))
            result = self.client.command('status')
            if result['admitting']:
                raise RuntimeError('Remote admission unexpectedly reopened')
            drained = result['drained'] and result['active']==0

    def _resume(self):
        if self.u.permits():
            if not self.r.enable(): raise RuntimeError('Gateway authorization failed')
        self.ready = True

    def startup(self, timeout=5):
        with self.lock:
            self._drain(timeout)
            self.u.startup()
            # Explicit reconciliation after verified remote drain.
            with self.r.lock:
                self.r.fault = False
            self._resume()

    def invoke(self, principal, action, token=None, timeout=5):
        if action not in ('normal','maintenance','acquire','release'):
            raise ValueError('Unknown operation')
        self.u._authorize(principal, 'trainer' if action in ('acquire','release') else 'operator')
        with self.lock:
            if not self.ready or self.r.fault: raise RuntimeError('Reconciliation required')
            self._drain(timeout)
            result = self.u.invoke(principal,action,token,timeout)
            self._resume()
            return result

    def close(self):
        with self.lock:
            self.ready = False
            try:
                self.r.shutdown()
            finally:
                self.u.close()
