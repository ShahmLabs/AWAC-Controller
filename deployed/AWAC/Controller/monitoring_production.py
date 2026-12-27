"""Scoped production notification and maintenance adapters. No automatic provisioning."""
import json, re, subprocess, urllib.request, uuid
from pathlib import Path
from coordination import KumaPause
from maintenance_exclusion import MutationGate

SCOPE_SOURCE = "'use strict';\nconst fs = require('fs');\nconst {io} = require('/app/node_modules/socket.io-client');\nlet stage='input';\nconst fail=(code)=>{throw Error(code)};\n(async () => {\n const input = JSON.parse(fs.readFileSync(0,'utf8'));\n const allowed = ['getMaintenance','getMonitorMaintenance','getMaintenanceStatusPage'];\n if (input.event !== 'readScope' || !Number.isSafeInteger(input.id) || input.id <= 0 || !(typeof input.token === 'string' || (typeof input.username === 'string' && typeof input.password === 'string'))) fail('invalid_input');\n stage='connect';\n const socket = io('http://127.0.0.1:4301',{reconnection:false,timeout:4000,autoConnect:false});\n try {\n  await new Promise((resolve,reject)=>{socket.once('connect',resolve);socket.once('connect_error',()=>reject(Error('connection_failed')));socket.connect();});\n  const rpc = (name,...args) => new Promise((resolve,reject)=>socket.timeout(5000).emit(name,...args,(err,result)=>{\n   if(err) return reject(Error('timeout'));\n   if(result?.tokenRequired===true) return reject(Error('2fa_required'));\n   if(!result || typeof result!=='object') return reject(Error('invalid_ack'));\n   if(result.ok!==true) return reject(Error('denied'));\n   resolve(result);\n  }));\n  stage='login';\n  if (typeof input.username === 'string') await rpc('login',{username:input.username,password:input.password});\n  else await rpc('loginByToken',input.token);\n  const result = [];\n  for(let i=0;i<2;i++){\n   const row={};\n   for(const event of allowed){stage=event;row[event]=await rpc(event,input.id);}\n   result.push(row);\n  }\n  process.stdout.write(JSON.stringify(result));\n } finally {socket.disconnect();}\n})().catch(e=>{const safe=['invalid_input','connection_failed','timeout','2fa_required','invalid_ack','denied'];process.stderr.write('AWAC_RPC:'+stage+':'+(safe.includes(e.message)?e.message:'internal_error'));process.exitCode=1;});\n"

def read_protected(path):
    """Machine DPAPI; ciphertext on stdin, plaintext only in process memory."""
    code = "$ErrorActionPreference='Stop'; $b=[Convert]::FromBase64String([Console]::In.ReadToEnd()); $p=[Security.Cryptography.ProtectedData]::Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine); try {[Console]::Out.Write([Convert]::ToBase64String($p))} finally {[Array]::Clear($p,0,$p.Length)}"
    import base64
    result=subprocess.run([r'C:\Program Files\PowerShell\7\pwsh.exe','-NoProfile','-NonInteractive','-Command',code],input=Path(path).read_text(encoding='ascii'),text=True,capture_output=True,timeout=15)
    if result.returncode: raise RuntimeError('DPAPI credential decryption failed')
    try: return json.loads(base64.b64decode(result.stdout,validate=True))
    except Exception: raise RuntimeError('Invalid protected credentials') from None

class KumaTransport:
    def __init__(self, token_file, runner=subprocess.run):
        self.token_file=Path(token_file); self.runner=runner
    def rpc(self, event, record):
        if event in {'pauseMaintenance','resumeMaintenance'}:
            return MutationGate(self.token_file.parent).controller(record, lambda: self._controller_mutation(event,record))
        return self._rpc(event,record)
    def _controller_mutation(self, event, record):
        self.read(record)  # Revalidate exact scope while holding writer lock.
        return self._rpc(event, record)
    def _rpc(self, event, record):
        if event not in {'getMaintenance','getMonitorMaintenance','getMaintenanceStatusPage','pauseMaintenance','resumeMaintenance'} or type(record) is not int or record<=0: raise ValueError('RPC scope denied')
        if self.token_file.suffix=='.dpapi':
            auth=read_protected(self.token_file)['kuma']
        else: # Legacy laboratory fixture only; production passes .dpapi exclusively.
            auth={'token':self.token_file.read_text(encoding='utf-8-sig').strip()}
        if not isinstance(auth,dict): raise ValueError('Invalid Kuma credential')
        source=Path(__file__).with_name('kuma_rpc.js').read_text()
        p=self.runner(['docker','exec','-i','local-uptime-kuma','node','-e',source],input=json.dumps({**auth,'event':event,'id':record}),text=True,capture_output=True,timeout=20)
        if p.returncode:
            match=re.fullmatch(r'AWAC_RPC:(input|connect|login|getMaintenance|getMonitorMaintenance|getMaintenanceStatusPage|pauseMaintenance|resumeMaintenance):(invalid_input|connection_failed|timeout|2fa_required|invalid_ack|denied|internal_error)',p.stderr.strip())
            raise RuntimeError('Kuma RPC '+': '.join(match.groups()) if match else 'Kuma RPC process failed (no safe diagnostic)')
        try: result=json.loads(p.stdout)
        except ValueError: raise RuntimeError('Invalid Kuma response') from None
        if not isinstance(result,dict) or result.get('ok') is not True: raise RuntimeError('Kuma RPC not acknowledged')
        return result
    def read(self, record):
        if type(record) is not int or record != 4:
            raise ValueError('RPC scope denied')
        if self.token_file.suffix == '.dpapi':
            auth = read_protected(self.token_file)['kuma']
        else:
            auth = {'token': self.token_file.read_text(encoding='utf-8-sig').strip()}
        if not isinstance(auth, dict): raise ValueError('Invalid Kuma credential')
        p = self.runner(['docker.exe','--context','desktop-linux','exec','-i','local-uptime-kuma','node','-e',SCOPE_SOURCE],input=json.dumps({**auth,'event':'readScope','id':record}),text=True,capture_output=True,timeout=45)
        if p.returncode:
            match=re.fullmatch(r'AWAC_RPC:(input|connect|login|getMaintenance|getMonitorMaintenance|getMaintenanceStatusPage):(invalid_input|connection_failed|timeout|2fa_required|invalid_ack|denied|internal_error)',p.stderr.strip())
            raise RuntimeError('Kuma RPC '+': '.join(match.groups()) if match else 'Kuma RPC process failed (no safe diagnostic)')
        try: rows=json.loads(p.stdout)
        except ValueError: raise RuntimeError('Invalid Kuma response') from None
        if not isinstance(rows,list) or len(rows)!=2: raise RuntimeError('Scope verification failed')
        observed=[]
        for row in rows:
            if not isinstance(row,dict) or set(row)!={'getMaintenance','getMonitorMaintenance','getMaintenanceStatusPage'} or any(not isinstance(v,dict) or v.get('ok') is not True for v in row.values()): raise RuntimeError('Scope verification failed')
            m=row['getMaintenance'].get('maintenance')
            if not isinstance(m,dict) or type(m.get('id')) is not int or m['id']!=record or m.get('title')!='AWAC' or m.get('strategy')!='manual' or type(m.get('active')) is not bool: raise RuntimeError('Scope verification failed')
            monitors=row['getMonitorMaintenance'].get('monitors')
            if not isinstance(monitors,list) or len(monitors)!=1 or not isinstance(monitors[0],dict) or type(monitors[0].get('id')) is not int or monitors[0]['id']!=86 or row['getMaintenanceStatusPage'].get('statusPages')!=[]: raise RuntimeError('Scope verification failed')
            observed.append({'id':record,'title':'AWAC','strategy':'manual','active':m['active'],'monitors':[86]})
        if observed[0]!=observed[1]: raise RuntimeError('Scope changed during probe')
        return observed[0]
    def scoped(self,record):
        def change(i,value):
            current=self.read(i)
            if current.get('id')!=record or current.get('title')!='AWAC' or current.get('strategy')!='manual' or current.get('monitors')!=[86] or type(current.get('active')) is not bool: raise RuntimeError('Maintenance scope drift')
            self.rpc('resumeMaintenance' if value else 'pauseMaintenance',i)
        return KumaPause(self.read,change,record,[86],'AWAC')

class ServiceAPI:
    def __init__(self,config, opener=urllib.request.urlopen):
        self.config=Path(config); self.opener=opener
    def submit(self,sequence,payload):
        if type(sequence) is not int or sequence<=0 or not isinstance(payload,dict) or payload.get('source')!='AWAC' or payload.get('mode') not in {'normal','maintenance','training'}: raise ValueError('Invalid AWAC event')
        cfg=read_protected(self.config)['service'] if self.config.suffix=='.dpapi' else json.loads(self.config.read_text(encoding='utf-8-sig'))
        namespace=str(uuid.UUID(cfg['namespace'])); token=cfg['token']; target=cfg['webhook']
        if not isinstance(token,str) or not token or '\n' in token or '\r' in token: raise ValueError('Invalid credential')
        if not isinstance(target,str) or not re.fullmatch(r'https://(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]+',target): raise ValueError('Invalid dedicated webhook')
        mode=payload['mode']; event_id=f'awac-{namespace}-{sequence}'
        request={'event_id':event_id,'name':'AWAC','message':f'AWAC mode: {mode}','url':target,'metadata':{'source':'AWAC','mention_everyone':False},'discord_payload':{'username':'AWAC | PC','allowed_mentions':{'parse':[]},'embeds':[{'title':'AI workload availability','description':f'Mode: {mode}','color':{'normal':5763719,'maintenance':15105570,'training':3447003}[mode]}]}}
        req=urllib.request.Request('http://127.0.0.1:8718/v1/events',data=json.dumps(request).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+token},method='POST')
        try:
            with self.opener(req,timeout=12) as response:
                result=json.loads(response.read(65536)); return response.status==202 and result.get('accepted') is True and result.get('event_id')==event_id
        except Exception: return False
