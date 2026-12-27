"""Narrow private backend transport via the trusted gateway container. No public bypass."""
import json, subprocess
from adapters import Ollama
class PrivateOllama:
    def __init__(self, drained, runner=subprocess.run): self.drained,self.runner=drained,runner
    def docker(self,*args,stdin=None):
        return self.runner(['docker.exe','--context','desktop-linux',*args],input=stdin,text=True,capture_output=True,check=True,timeout=20).stdout
    def verify(self):
        rows=json.loads(self.docker('inspect','ollama','awac-gateway'))
        if len(rows)!=2: raise RuntimeError('Container identity drift')
        b,g=rows
        for c,n,s in [(b,'/ollama','ollama'),(g,'/awac-gateway','awac-gateway')]:
            if c['Name']!=n or not c['State']['Running'] or c['Config']['Labels']['com.docker.compose.project']!='local-ai' or c['Config']['Labels']['com.docker.compose.service']!=s: raise RuntimeError('Container identity drift')
        if set(b['NetworkSettings']['Networks'])!={'awac-ollama-private'} or set(g['NetworkSettings']['Networks'])!={'awac-ollama-private','homelab-network'} or any(b['NetworkSettings']['Ports'].values()): raise RuntimeError('Private topology drift')
        return g['Id']
    def request(self,method,path,body):
        if (method,path)==('GET','/api/ps') and body is None: pass
        elif (method,path)==('POST','/api/generate') and isinstance(body,dict) and set(body)=={'model','keep_alive','stream'} and isinstance(body['model'],str) and body['model'] and type(body['keep_alive']) is int and body['keep_alive']==0 and body['stream'] is False:
            if self.drained() is not True: raise RuntimeError('Gateway drain not proven')
        else: raise PermissionError('Private API operation denied')
        ident=self.verify()
        code="import json,sys,urllib.request; x=json.load(sys.stdin); r=urllib.request.Request('http://awac-backend:11434'+x['path'],data=None if x['body'] is None else json.dumps(x['body']).encode(),headers={'Content-Type':'application/json'},method=x['method']); print(urllib.request.urlopen(r,timeout=10).read(1048577).decode())"
        # Private backend DNS must be unique; see migration network aliases.
        return json.loads(self.docker('exec','-i',ident,'python','-c',code,stdin=json.dumps(dict(method=method,path=path,body=body))))
    def inventory(self): return Ollama(self.request).inventory()
    def unload(self,allowed): return Ollama(self.request).unload(allowed)
