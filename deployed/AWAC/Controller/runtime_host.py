"""Single-instance runtime lifecycle; transport supplies trusted OS identity."""
import os
import threading
from hardened import Principal

class InstanceLock:
    def __init__(self,path):
        self.file=open(path,'a+b')
        try:
            if os.fstat(self.file.fileno()).st_size == 0:
                self.file.write(b'\0'); self.file.flush()
            self.file.seek(0)
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self.file.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:
            self.file.close(); raise
    def close(self): self.file.close()

class Host:
    def __init__(self, path, factory, readers):
        self.lock=threading.RLock()
        self.instance=InstanceLock(path)
        self.bridge=None
        self.readers=frozenset(readers)
        self.closed=False
        try:
            self.bridge=factory()
            self.bridge.startup()
        except BaseException:
            try:
                if self.bridge is not None: self.bridge.close()
            finally: self.instance.close()
            raise
    def dispatch(self, identity, request):
        # Identity is a separate argument from the trusted transport, never JSON.
        if not isinstance(identity,str) or identity not in self.readers: raise PermissionError('Denied')
        if not isinstance(request,dict) or not set(request)<={'action','token'} or 'action' not in request: raise ValueError('Invalid request')
        action=request['action']; token=request.get('token')
        if action not in ('status','normal','maintenance','acquire','release') or (action=='release' and not isinstance(token,str)) or (action!='release' and 'token' in request): raise ValueError('Invalid operation')
        with self.lock:
            if self.closed: raise RuntimeError('Host closed')
            if action=='status':
                s=self.bridge.u.status()
                return {'mode':s['mode'],'target':s['target'],'ready':self.bridge.ready,'fault':self.bridge.r.fault}
            result=self.bridge.invoke(Principal(identity),action,token)
            return {'token':result} if action=='acquire' else {'ok':True}
    def close(self):
        with self.lock:
            if self.closed: return
            self.closed=True
            try: self.bridge.close()
            finally: self.instance.close()
