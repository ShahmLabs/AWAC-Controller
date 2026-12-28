"""Read-only local build provenance verifier. No build, pull, tag or restore.
Requires a separately provisioned protected path map and trusted builder signing key.
"""
import hashlib,hmac,stat,time,re
from pathlib import Path
from wud_schema2 import require,fields,verify_candidate,file_bytes,strict_json,canonical,digest,sha

def hash_file(path,deadline):
    p=Path(path)
    require(p.is_absolute(),'absolute protected path required')
    for item in (p,*p.parents):
        s=item.lstat();require(not item.is_symlink() and not (getattr(s,'st_file_attributes',0)&0x400),'redirected provenance path')
    start=p.stat();require(stat.S_ISREG(start.st_mode),'provenance input is not a file')
    h=hashlib.sha256()
    with p.open('rb') as f:
        while True:
            require(time.monotonic()<deadline,'provenance deadline exceeded')
            chunk=f.read(1024*1024)
            if not chunk:break
            h.update(chunk)
    end=p.stat();require((start.st_size,start.st_mtime_ns,start.st_ino)==(end.st_size,end.st_mtime_ns,end.st_ino),'provenance file changed')
    return h.hexdigest()

def local_identity(service,candidate,policy,key,attestation,inspect,container,timeout=60,*,deployed=False):
    identity=verify_candidate(service,candidate);require(candidate['kind']=='local','local candidate required')
    fields(policy,'inputs bases mounts recovery');fields(attestation,'body signature')
    body=attestation['body'];fields(body,'schema service candidate source image platform builder')
    require(len(key)==32 and sha(attestation['signature']),'builder authentication')
    require(hmac.compare_digest(hmac.new(key,canonical({'domain':'awac-local-build-v2','body':body}),hashlib.sha256).hexdigest(),attestation['signature']),'builder signature')
    require(type(body['schema']) is int and body['schema']==2 and body['service']==service and body['candidate']==identity and body['source']==candidate['source'] and body['image']==candidate['image'] and body['platform']==candidate['platform'] and body['builder']=='WUD-reviewed-builder','attestation binding')
    deadline=time.monotonic()+timeout
    for group in ('inputs','bases','mounts'):
        require(isinstance(policy[group],dict) and set(policy[group])==set(candidate[group]),'provenance mapping mismatch')
    for name,path in policy['inputs'].items():require(hash_file(path,deadline)==candidate['inputs'][name],'build input drift')
    for name,repo in policy['bases'].items():
        require(isinstance(repo,str) and re.fullmatch(r'[a-z0-9][a-z0-9./_-]+',repo) is not None,'invalid base repository')
        ref=repo+'@sha256:'+candidate['bases'][name];rows=inspect(ref)
        require(len(rows)==1 and rows[0]['Os']+'/'+rows[0]['Architecture']==candidate['platform'] and ref in (rows[0].get('RepoDigests') or []),'base image provenance drift')
    for name,m in policy['mounts'].items():
        fields(m,'path source destination');require(hash_file(m['path'],deadline)==candidate['mounts'][name],'runtime-mounted code drift')
        matches=[x for x in container['Mounts'] if x.get('Destination')==m['destination']]
        require(len(matches)==1 and matches[0].get('Type')=='bind' and matches[0].get('Source')==m['source'] and matches[0].get('RW') is False,'runtime mount drift')
    fields(policy['recovery'],'archive config data')
    for name,path in policy['recovery'].items():require(hash_file(path,deadline)==candidate['recovery'][name],'recovery asset drift')
    for image in (candidate['image'],candidate['recovery']['image']):
        rows=inspect('sha256:'+image)
        require(len(rows)==1 and rows[0]['Id']=='sha256:'+image and rows[0]['Os']+'/'+rows[0]['Architecture']==candidate['platform'],'local image identity drift')
    require(container['Image']=='sha256:'+(candidate['image'] if deployed else candidate['recovery']['image']),'observed image does not match deployment phase')
    return {'verified':True,'candidate_sha256':identity,'source':candidate['source'],'image':'sha256:'+candidate['image'],'builder_attestation_sha256':digest(attestation)}
