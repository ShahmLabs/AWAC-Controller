"""Drop-in host worker CLI, uses the protected named pipe instead of shared database writes."""
import argparse,json,re,sys
from pathlib import PureWindowsPath
from win_pipe import client
from worker_dispatch import PRODUCERS
ROOT=PureWindowsPath(r'C:\Program Files\AWAC')
def request_for(db,action,producer,token=None):
    if producer not in PRODUCERS or PureWindowsPath(db)!=ROOT/(PRODUCERS[producer]+'.db'): raise ValueError('Unexpected worker scope')
    if action=='enter' and token is None: return {'action':'worker-enter','producer':producer}
    if action=='leave' and isinstance(token,str) and re.fullmatch('[0-9a-f]{32}',token): return {'action':'worker-leave','producer':producer,'token':token}
    raise ValueError('Invalid ticket request')
def run(argv=None):
    p=argparse.ArgumentParser(); p.add_argument('db');p.add_argument('action');p.add_argument('producer');p.add_argument('token',nargs='?');a=p.parse_args(argv)
    request=request_for(a.db,a.action,a.producer,a.token)
    # The controller task waits one minute before restarting. Give an existing
    # ticket time to drain, but never replay a request after a lost reply.
    response=client('AWAC-Workers',request,timeout=120 if a.action=='leave' else 10)
    if response.get('ok') is not True: raise RuntimeError('Admission rejected')
    r=response['result']
    if a.action=='enter' and not (r=={'admitted':False} or (set(r)=={'admitted','token'} and r['admitted'] is True and re.fullmatch('[0-9a-f]{32}',r['token']))): raise RuntimeError('Invalid admission response')
    if a.action=='leave' and r!={'released':True}: raise RuntimeError('Invalid release response')
    print(json.dumps(r))
def main():
    try:
        run()
    except Exception as exc:
        action='release' if len(sys.argv)>2 and sys.argv[2]=='leave' else 'admission'
        print(f'HLV media {action} unavailable ({type(exc).__name__})',file=sys.stderr)
        sys.exit(1)

if __name__=='__main__':
    main()
