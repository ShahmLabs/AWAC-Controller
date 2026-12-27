"""Canonical Compose image transport. Only callable under a controller-owned update interlock.
No standalone CLI. Image must already be local. No pulls or unrelated service recreation.
"""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
from update_transaction import UpdateTransaction

def sha(data): return hashlib.sha256(data).hexdigest()
class DockerUpdate:
    def __init__(self,root,guard,verify_topology,runner=subprocess.run, ambiguity_path=None):
        self.root=Path(root); self.path=self.root/'compose.yaml'
        self.guard,self.verify_topology,self.runner=guard,verify_topology,runner
        self.ambiguity=Path(ambiguity_path) if ambiguity_path else self.root/".awac-update-ambiguous.json"
    def run(self,*args):
        return self.runner(['docker.exe','--context','desktop-linux',*args],capture_output=True,text=True,check=True,timeout=90).stdout.strip()
    def compose(self,*args):
        return self.run('compose','--project-directory',str(self.root),'-f',str(self.path),'-f',str(self.root/'compose.stability.yaml'),*args)
    def check(self):
        if self.guard() is not True: raise PermissionError('Update interlock not held')
    def current(self):
        self.check(); rows=json.loads(self.run('inspect','ollama'))
        if len(rows)!=1: raise RuntimeError('Ambiguous backend')
        c=rows[0]; labels=c['Config']['Labels']
        if c['Name']!='/ollama' or labels.get('com.docker.compose.project')!='local-ai' or labels.get('com.docker.compose.service')!='ollama': raise RuntimeError('Backend identity drift')
        return UpdateTransaction.image(c['Image'])
    def replace(self,image):
        self.check(); image=UpdateTransaction.image(image)
        if self.ambiguity.exists(): raise RuntimeError("Unreconciled Docker operation; no recreation allowed")
        if self.run('image','inspect',image,'--format','{{.Id}}')!=image: raise RuntimeError('Local immutable image unavailable')
        raw=self.path.read_bytes(); cfg=json.loads(raw)
        if cfg.get('name')!='local-ai' or set(cfg['services'])!={'ollama','awac-gateway'}: raise RuntimeError('Unexpected canonical Compose')
        b=cfg['services']['ollama']
        if b.get('pull_policy')!='never' or b.get('ports') or set(b['networks'])!={'awac-private'}: raise RuntimeError('Unsafe backend configuration')
        # Verify the currently resolved file before editing it. Never hide override drift.
        before=json.loads(self.compose('config','--format','json'))
        b['image']=image
        updated=(json.dumps(cfg,indent=2)+'\n').encode()
        self.check()
        if self.path.read_bytes()!=raw: raise RuntimeError('Concurrent Compose modification')
        self.atomic(updated)
        try:
            after=json.loads(self.compose('config','--format','json'))
            before['services']['ollama']['image']=image
            if after!=before: raise RuntimeError('Resolved Compose changed beyond image')
        except BaseException:
            if self.path.read_bytes()==updated: self.atomic(raw)
            raise
        # Record before daemon mutation, retaining marker on timeout or unknown result.
        # A nonzero Docker exit is not proof that no daemon-side changes occurred.
        try:
            self.check()
            with self.ambiguity.open('x',encoding='utf8') as f:
                json.dump({'target':image,'before_sha256':sha(raw),'candidate_sha256':sha(updated)},f)
                f.flush(); os.fsync(f.fileno())
        except BaseException:
            if not self.ambiguity.exists() and self.path.read_bytes()==updated: self.atomic(raw)
            raise
        self.compose('up','-d','--no-deps','--pull','never','--no-build','--force-recreate','ollama')
        if self.current()!=image or self.verify_topology() is not True: raise RuntimeError('Update not verified')
        self.ambiguity.unlink()
    def atomic(self,data):
        fd,tmp=tempfile.mkstemp(prefix='.awac-',dir=self.root)
        try:
            with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,self.path)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
