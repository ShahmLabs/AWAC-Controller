"""Protected runtime configuration preparation; no live activation."""
import hashlib, json, re, sys
from pathlib import Path
from boundaries import Boundary

STAGES = {
    'docker': ('AWAC-Docker-20261129-022252-666','01590FF769CCAE608B8C37779012307F20CEB829D21D294A264D8865A6676621'),
    'isolation': ('AWAC-Isolation-20261129-025144-699','DE9B2815E8F2975AE9E2599EA6EF9C5C026EAEA1A204454F3EB29B674DCEF9CF'),
    'nextcloud': ('AWAC-Nextcloud-20261129-135846-442','716EC86F937080D4DEF2FF46D7EE619B35E14B8AD3C5AA6EBFE86F36EBEA3CA8'),
    'workers': ('AWAC-WorkerHooks-20261129-024826-307','CB304910FD2E95C58901608C1CC15C3BBDCCEC59D3335930FFC6F060CBE6F0AC'),
}
def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest().upper()
def verify_stage(base, name, expected):
    stage=Path(base)/name
    manifest=stage/'manifest.json'
    if digest(manifest)!=expected: raise RuntimeError('Stage manifest drift: '+name)
    return stage,json.loads(manifest.read_text(encoding='utf-8-sig'))
def prepare(root, base, sid):
    root=Path(root)
    if not re.fullmatch(r'S-1-5-21-(?:\d+-){3}\d+',sid): raise ValueError('Invalid operator SID')
    stages={k:verify_stage(base,*v) for k,v in STAGES.items()}
    docker,dm=stages['docker']; isolation,im=stages['isolation']
    for name,stage in [('gateway',docker),('whisper',isolation)]:
        key=(stage/'key.bin').read_bytes()
        if len(key)!=32: raise ValueError('Invalid staged key')
        if name=='gateway' and hashlib.sha256(key).hexdigest().upper()!=dm['keyHash']: raise RuntimeError('Gateway key drift')
        with (root/(name+'.key')).open('xb') as f: f.write(key)
    for name in ('photoprism','hevc','whisper'):
        b=Boundary(root/(name+'.db'))
        if not b.paused(): raise RuntimeError('Boundary not closed')
    cfg={'operators':[sid],'trainers':[sid],'gpu_uuid':'GPU-2f595651-da28-f720-f11e-2e9f23b6fded','max_used_mib':None,'kuma_record':None,'whisper_project':None,'whisper_network':'awac-whisper-private','allowed_models':['qwen3.5:4b-q4_K_M']}
    with (root/'config.pending.json').open('x',encoding='utf8') as f: json.dump(cfg,f,indent=2)
    with (root/'activation.pending.json').open('x',encoding='utf8') as f: json.dump({'state':'PreparedNotActivated','stages':STAGES,'blockers':['explicit GPU idle ceiling','Kuma record and token','ServiceAPI credentials','Whisper project identity','protected interpreter','transactional worker deployment']},f,indent=2)
if __name__=='__main__':
    prepare(*sys.argv[1:]); print('PASS: protected configuration prepared with closed boundaries; activation disabled')
