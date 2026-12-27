"""Validate protected credential/config values locally; do not create maintenance or send notifications."""
import json,re,uuid
from pathlib import Path
from initial_activation import atomic_json
from monitoring_production import KumaTransport,read_protected

def validate(config,token,service):
    if isinstance(token,dict):
        if set(token)!={'username','password'} or any(not isinstance(v,str) or not 1<=len(v)<=4096 or '\x00' in v for v in token.values()): raise ValueError('Invalid Kuma login')
    elif not isinstance(token,str) or not 1<=len(token)<=8192 or any(c in token for c in '\r\n'): raise ValueError('Invalid Kuma token')
    if type(config['kuma_record']) is not int or config['kuma_record']<=0: raise ValueError('Invalid maintenance record ID')
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,100}',config['whisper_project'] or ''): raise ValueError('Invalid Whisper project')
    if config['whisper_network']!='awac-whisper-private': raise ValueError('Invalid Whisper private network')
    ceiling=config['max_used_mib']
    if ceiling is not None and (type(ceiling) is not int or not 0<=ceiling<24576): raise ValueError('Invalid GPU ceiling')
    if set(service)!={'namespace','token','webhook'}: raise ValueError('Invalid ServiceAPI config')
    uuid.UUID(service['namespace'])
    if not isinstance(service['token'],str) or not service['token'] or any(c in service['token'] for c in '\r\n'): raise ValueError('Invalid ServiceAPI token')
    if not re.fullmatch(r'https://(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]+',service['webhook']): raise ValueError('Invalid dedicated webhook')
    return True

def verify(root):
    p=Path(root); config=json.loads((p/'config.pending.json').read_text(encoding='utf-8-sig')); secrets=read_protected(p/'credentials.dpapi'); token=secrets['kuma'];service=secrets['service']
    validate(config,token,service)
    if KumaTransport(p/'credentials.dpapi').scoped(config['kuma_record']).snapshot() is not False: raise RuntimeError('AWAC record must be dedicated and initially paused')
    atomic_json(p/'credentials.checked.json',{'state':'KumaScopeVerified','serviceapi':'ConfiguredNotDelivered'})
if __name__=='__main__':
    import sys
    try: verify(sys.argv[1]); print('PASS: credential format and authenticated Kuma monitor 86 scope; no notification sent')
    except Exception as e:
        # Only explicitly allowlisted diagnostic strings may leave this process.
        safe={'Invalid Kuma login','Invalid Kuma token','Invalid maintenance record ID','Invalid Whisper project','Invalid Whisper private network','Invalid GPU ceiling','Invalid ServiceAPI config','Invalid ServiceAPI token','Invalid dedicated webhook','DPAPI credential decryption failed','Invalid protected credentials','Invalid Kuma credential','Invalid Kuma response','Kuma RPC not acknowledged','Kuma RPC process failed (no safe diagnostic)','Invalid maintenance object','Maintenance id mismatch','Maintenance title mismatch','Maintenance strategy mismatch','Invalid maintenance active type','Unexpected status page scope','Invalid maintenance monitor response','Maintenance monitor scope mismatch','Duplicate monitor scope','Kuma maintenance scope drift','AWAC record must be dedicated and initially paused'}
        message=str(e)
        rpc=re.fullmatch(r'Kuma RPC (input|connect|login|getMaintenance|getMonitorMaintenance|getMaintenanceStatusPage|pauseMaintenance|resumeMaintenance): (invalid_input|connection_failed|timeout|2fa_required|invalid_ack|denied|internal_error)',message)
        print('FAIL: '+(message if message in safe or rpc else 'Unexpected '+type(e).__name__+' during credential verification')+'; no activation',file=sys.stderr);sys.exit(1)
