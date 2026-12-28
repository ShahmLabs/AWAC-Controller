"""Independently read local image identity and registry manifest bytes; never pull/build.
A missing candidate or registry observation blocks verification.
"""
import hashlib,json
from wud_schema2 import require,strict_json,verify_candidate

def manifest(raw,expected):
    require(isinstance(raw,bytes),'manifest bytes required')
    # Buildx may add a display newline. Only accept bytes whose digest actually matches.
    for b in (raw,raw[:-1] if raw.endswith(b'\n') else raw):
        if hashlib.sha256(b).hexdigest()==expected:
            return strict_json(b)
    raise ValueError('manifest digest mismatch')

def registry_identity(service,candidate,inspect,raw_manifest):
    verify_candidate(service,candidate)
    require(candidate['kind']=='registry','registry only')
    ref=candidate['repository']+'@sha256:'+candidate['manifest']
    top=manifest(raw_manifest(ref),candidate['manifest'])
    if 'manifests' in top:
        rows=[m for m in top['manifests'] if m.get('platform',{}).get('os')=='linux' and m.get('platform',{}).get('architecture')=='amd64' and not m.get('platform',{}).get('variant')]
        require(len(rows)==1 and rows[0].get('digest')=='sha256:'+candidate['platform_manifest'],'platform manifest mismatch')
        leaf=manifest(raw_manifest(candidate['repository']+'@sha256:'+candidate['platform_manifest']),candidate['platform_manifest'])
    else:
        require(candidate['manifest']==candidate['platform_manifest'],'single manifest mismatch');leaf=top
    require(leaf.get('config',{}).get('digest')=='sha256:'+candidate['image'],'manifest config digest mismatch')
    local=inspect('sha256:'+candidate['image'])
    require(len(local)==1 and local[0]['Id']=='sha256:'+candidate['image'] and local[0]['Os']+'/'+local[0]['Architecture']==candidate['platform'],'local image mismatch')
    aliases={ref,ref.removeprefix('docker.io/'),candidate['repository']+'@sha256:'+candidate['platform_manifest'],(candidate['repository']+'@sha256:'+candidate['platform_manifest']).removeprefix('docker.io/')}
    require(bool(aliases.intersection(local[0].get('RepoDigests') or [])),'local repository provenance mismatch')
    return {'image':local[0]['Id'],'manifest':candidate['manifest'],'platform_manifest':candidate['platform_manifest'],'verified':True}
