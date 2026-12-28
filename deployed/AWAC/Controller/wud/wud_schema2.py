"""Read-only Schema 2 integration boundary. No deployment authority or lock acquisition.
WUD must provision the protected key and write the signed records. No fixture fallback.
"""
import hashlib,hmac,json,re,time,os,stat
from pathlib import Path
HEX=re.compile(r'[a-f0-9]{64}\Z')
ID=re.compile(r'[a-f0-9]{32}\Z')
SERVICES={'ollama':'registry','local-whispersubs-gpu-worker':'local','local-whispersubs-chunk-proxy':'local'}

def require(condition,message):
    if not condition: raise ValueError(message)
def sha(value): return isinstance(value,str) and HEX.fullmatch(value) is not None
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
def digest(obj): return hashlib.sha256(canonical(obj)).hexdigest()
def strict_json(raw):
    def pairs(items):
        result={}
        for k,v in items:
            require(k not in result,'duplicate JSON key');result[k]=v
        return result
    def invalid(value): raise ValueError('non-finite JSON')
    return json.loads(raw.decode('utf-8-sig'),object_pairs_hook=pairs,parse_constant=invalid)
def file_bytes(path,limit=1024*1024):
    p=Path(path); s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and not (getattr(s,'st_file_attributes',0)&0x400),'unsafe file')
    with p.open('rb') as f:
        raw=f.read(limit+1)
    require(len(raw)<=limit,'oversized record')
    return raw

def fields(obj,expected): require(isinstance(obj,dict) and set(obj)==set(expected.split()),'unexpected record fields')
def identifier(value):return isinstance(value,str) and ID.fullmatch(value) is not None

def verify_candidate(service,c):
    require(service in SERVICES and isinstance(c,dict) and c.get('kind')==SERVICES[service],'candidate route')
    require(c.get('platform')=='linux/amd64' and sha(c.get('image')),'platform/image')
    if c['kind']=='registry':
        fields(c,'kind platform image repository manifest platform_manifest policy')
        require(c['repository']=='docker.io/ollama/ollama' and c['policy']=='AWACRegistry','repository/policy')
        require(sha(c['manifest']) and sha(c['platform_manifest']),'manifest identity')
    else:
        fields(c,'kind platform image policy source inputs bases mounts recovery')
        require(c['policy']=='AWACLocalBuild','policy')
        for k in ('inputs','bases','mounts'):
            require(isinstance(c[k],dict) and all(isinstance(n,str) and n and sha(v) for n,v in c[k].items()),'provenance fields')
        require(c['inputs'] and c['bases'],'missing build inputs')
        require(c['source']==digest({k:c[k] for k in ('inputs','bases','mounts')}),'source identity')
        fields(c['recovery'],'image archive config data')
        require(all(sha(v) for v in c['recovery'].values()),'recovery identity')
    return digest(c)

class Records:
    """Fixed paths, read-only. The key is a provisioned trust boundary, not created here.
    File ACL/provisioning acceptance is required before this can become authority.
    """
    def __init__(self,wud,clock=time.time): self.root=Path(wud);self.clock=clock
    def read(self,name,domain):
        require(name in ('awac-approval-v2.json','awac-attempt-v2.json','awac-terminal-v2.json','awac-cancel-v2.json','awac-lock-v2.json','awac-recovery-v2.json','awac-finalize-v2.json','awac-guard-v2.json','awac-release-v2.json'),'record path')
        key=file_bytes(self.root/'awac-schema2.key',32);require(len(key)==32,'invalid key')
        raw=file_bytes(self.root/name);env=strict_json(raw);fields(env,'body signature')
        require(sha(env['signature']),'invalid signature')
        expected=hmac.new(key,canonical({'domain':domain,'body':env['body']}),hashlib.sha256).hexdigest()
        require(hmac.compare_digest(expected,env['signature']),'record authentication failed')
        return env['body'],hashlib.sha256(raw).hexdigest()
    def approval(self,service,generation,transaction,*,allow_expired=False):
        a,ah=self.read('awac-approval-v2.json','wud-awac-approval-v2')
        fields(a,'schema transaction service route generation candidate issued expires enabled')
        require(type(a['schema']) is int and a['schema']==2 and a['enabled'] is True,'approval schema or disabled')
        require(identifier(transaction) and identifier(generation) and a['transaction']==transaction and a['generation']==generation and a['service']==service and a['route']=='awac-aware','approval binding')
        now=self.clock();require(type(a['issued']) is int and type(a['expires']) is int and a['issued']<=now and 0<a['expires']-a['issued']<=900,'approval time range')
        require(allow_expired or now<a['expires'],'approval expired')
        verify_candidate(service,a['candidate'])
        return a,ah
    def attempt(self,approval,approval_hash,fence):
        a,ah=self.read('awac-attempt-v2.json','wud-awac-attempt-v2')
        fields(a,'schema transaction service generation approval candidate fence phase baseline')
        require(type(a['schema']) is int and a['schema']==2,'attempt schema')
        for k in ('transaction','service','generation'): require(a[k]==approval[k],'attempt binding')
        require(sha(fence) and a['fence']==fence and a['approval']==approval_hash and a['candidate']==digest(approval['candidate']),'attempt identity')
        require(a['phase'] in ('Reserved','Mutating','RecoveryRequired','VerificationPendingCommit','TerminalReceiptCommitted') and sha(a['baseline']),'attempt phase/baseline')
        return a,ah
    def terminal(self,attempt,attempt_hash):
        r,rh=self.read('awac-terminal-v2.json','wud-awac-terminal-v2')
        fields(r,'schema transaction service generation attempt candidate fence outcome verification receipt_id receipt_sha256')
        require(type(r['schema']) is int and r['schema']==2,'terminal schema')
        for k in ('transaction','service','generation','candidate','fence'):require(r[k]==attempt[k],'terminal binding')
        require(r['attempt']==attempt_hash and r['outcome'] in ('Healthy','RollbackHealthy') and sha(r['verification']) and identifier(r['receipt_id']) and sha(r['receipt_sha256']),'terminal identity')
        p=self.root/'managed-receipts'/('awac-'+r['receipt_id'])/'receipt.json'
        # Refuse redirected directories as well as redirected receipt files.
        for directory in (p.parent,p.parent.parent):
            s=directory.lstat();require(stat.S_ISDIR(s.st_mode) and not (getattr(s,'st_file_attributes',0)&0x400) and not directory.is_symlink(),'unsafe receipt directory')
        raw=file_bytes(p);require(hashlib.sha256(raw).hexdigest()==r['receipt_sha256'],'receipt drift')
        receipt=strict_json(raw)
        require(receipt.get('Transaction')==r['transaction'] and receipt.get('Container')==r['service'] and receipt.get('Status')==r['outcome'],'receipt content binding')
        return r,rh
    def breaker(self):
        p=self.root/'deployment-blocked.json'
        try:raw=file_bytes(p)
        except FileNotFoundError:return {'present':False,'sha256':None}
        return {'present':True,'sha256':hashlib.sha256(raw).hexdigest()}
