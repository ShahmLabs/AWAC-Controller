"""Read-only production probes. No mutation methods or credentials."""
import json, subprocess, urllib.request, urllib.parse

class WindowsTasks:
    def __init__(self, runner=subprocess.run): self.runner=runner
    def read(self, path, name):
        if not isinstance(path,str) or not path.startswith('\\') or not isinstance(name,str) or not name: raise ValueError('Invalid task identity')
        script = "$ErrorActionPreference='Stop'; $p=$env:AWAC_TASK_PATH; $n=$env:AWAC_TASK_NAME; $t=@(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq $p -and $_.TaskName -ceq $n }); if ($t.Count -ne 1) { throw 'Task identity ambiguous or missing' }; ConvertTo-Json -Compress -InputObject @{ enabled=$t[0].Settings.Enabled; state=[string]$t[0].State }"
        import os
        env=dict(os.environ, AWAC_TASK_PATH=path, AWAC_TASK_NAME=name)
        r=self.runner(['pwsh.exe','-NoProfile','-NonInteractive','-Command',script], env=env,capture_output=True,text=True,timeout=20,check=True)
        result=json.loads(r.stdout)
        if type(result.get('enabled')) is not bool or result.get('state') not in ('Ready','Running','Disabled','Queued'): raise RuntimeError('Invalid task evidence')
        return result

class OllamaReadOnly:
    def __init__(self, base='http://127.0.0.1:11434', opener=None):
        if base != 'http://127.0.0.1:11434': raise ValueError('Only local configured endpoint permitted')
        self.base=base
        self.opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(self, method, path, body=None):
        if method != 'GET' or path not in ('/api/ps','/api/version','/api/tags') or body is not None: raise PermissionError('Read-only probe')
        with self.opener.open(self.base+path,timeout=5) as response:
            raw=response.read(1048577)
            if len(raw)>1048576: raise ValueError('Response too large')
            result=json.loads(raw)
            if not isinstance(result,dict): raise ValueError('Invalid response')
            return result
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
