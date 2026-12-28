"""Strict comparison of actual Docker inspection against a reviewed protected baseline.
No baseline is auto-learned from a potentially compromised deployment.
"""
from wud_schema2 import require,digest,sha,fields

# Preserve the reviewed runtime digest when Compose reorders its worker overrides.
WORKER_ENV_ORDER = ('WHISPER_MODEL_DIR', 'WHISPER_MAX_LEN', 'WHISPER_VAD',
                    'WHISPER_SUPPRESS_NON_SPEECH', 'WHISPER_MAX_CONTEXT',
                    'WHISPER_IDLE_MINUTES', 'WHISPER_MODEL')

def runtime_config(name, cfg):
    runtime = {key: cfg.get(key) for key in ('Env','Entrypoint','Cmd','User','WorkingDir','Healthcheck')}
    env = runtime['Env']
    if name == '/local-whispersubs-gpu-worker' and env:
        names = [entry.partition('=')[0] for entry in env]
        prefix = dict(zip(names[:len(WORKER_ENV_ORDER)], env[:len(WORKER_ENV_ORDER)]))
        if len(set(names)) == len(names) and prefix.keys() == set(WORKER_ENV_ORDER):
            runtime['Env'] = [prefix[key] for key in WORKER_ENV_ORDER] + env[len(WORKER_ENV_ORDER):]
    return runtime

def projection(c):
    h=c['HostConfig'];cfg=c['Config'];net=c['NetworkSettings'];labels=cfg['Labels'] or {}
    # Keep exact aliases except dynamic per-container ID aliases.
    networks={name:sorted(a for a in (v.get('Aliases') or []) if a not in (c['Id'],c['Id'][:12])) for name,v in net['Networks'].items()}
    return {'name':c['Name'],'project':labels.get('com.docker.compose.project'),'service':labels.get('com.docker.compose.service'),
      'networks':networks,'ports':h.get('PortBindings') or {},'published':{k:v for k,v in (net.get('Ports') or {}).items() if v},
      'gpu':h.get('DeviceRequests') or [],'devices':h.get('Devices') or [],'privileged':h['Privileged'],
      'network_mode':h['NetworkMode'],'pid_mode':h.get('PidMode'),'ipc_mode':h.get('IpcMode'),
      'cap_add':h.get('CapAdd') or [],'cap_drop':h.get('CapDrop') or [],'security_opt':h.get('SecurityOpt') or [],
      'device_rules':h.get('DeviceCgroupRules') or [],'runtime':h.get('Runtime'),
      'mounts':sorted([{k:m.get(k) for k in ('Type','Source','Destination','RW','Propagation')} for m in c['Mounts']],key=lambda m:m['Destination']),
      # Hash, do not export environment or command contents.
      'runtime_config':digest(runtime_config(c['Name'],cfg))}

def verify(c,expected):
    fields(expected,'projection image');require(sha(expected['image']),'expected image')
    require(c['Image']=='sha256:'+expected['image'],'image drift')
    actual=projection(c)
    require(actual['privileged'] is False and not actual['devices'] and not actual['device_rules'],'privileged device access')
    require(actual==expected['projection'],'strict container configuration drift')
    return digest(actual)
