"""Drop-in host worker CLI, uses the protected named pipe instead of shared database writes."""
import argparse,json,os,re,sys,tempfile,time
from pathlib import Path, PureWindowsPath
from win_pipe import client
from worker_dispatch import PRODUCERS
ROOT=PureWindowsPath(r'C:\Program Files\AWAC')
def request_for(db,action,producer,token=None):
    if producer not in PRODUCERS or PureWindowsPath(db)!=ROOT/(PRODUCERS[producer]+'.db'): raise ValueError('Unexpected worker scope')
    if action=='enter' and token is None: return {'action':'worker-enter','producer':producer}
    if action=='leave' and isinstance(token,str) and re.fullmatch('[0-9a-f]{32}',token): return {'action':'worker-leave','producer':producer,'token':token}
    raise ValueError('Invalid ticket request')

def release_folder():
    return Path(os.environ['LOCALAPPDATA'])/'HomeLab'/'Coordinator'/'MediaReleases'


def protect(data, *, decrypt=False):
    """User-scoped Windows DPAPI. Never put a ticket in a filename or a retry command line."""
    import ctypes as c

    class Blob(c.Structure):
        _fields_ = [('size', c.c_uint32), ('data', c.c_void_p)]

    buf = c.create_string_buffer(data)
    source, target = Blob(len(data), c.addressof(buf)), Blob()
    crypt = c.WinDLL('crypt32', use_last_error=True)
    convert = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    if not convert(c.byref(source), None, None, None, None, 1, c.byref(target)):
        raise c.WinError(c.get_last_error())
    try:
        return c.string_at(target.data, target.size)
    finally:
        c.windll.kernel32.LocalFree(c.c_void_p(target.data))


def defer_release(producer, token):
    root = release_folder()
    root.mkdir(parents=True, exist_ok=True)
    data = protect(json.dumps([producer, token]).encode())
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    Path(stream.name).rename(Path(stream.name).with_suffix('.pending'))


def retry_releases():
    # HLV calls this only when the directory has pending work. Never replay entry.
    root = release_folder()
    deadline = time.monotonic() + 2
    for path in root.glob('*.pending'):
        if time.monotonic() >= deadline:
            break
        try:
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 4096:
                continue
            producer, token = json.loads(protect(path.read_bytes(), decrypt=True))
            request = request_for(ROOT/(PRODUCERS[producer]+'.db'), 'leave', producer, token)
            request['action'] = 'worker-confirm-release'
            reply = client('AWAC-Workers', request, timeout=1)
            if reply == {'ok': True, 'result': {'released': True}}:
                path.unlink()
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return int(any(root.glob('*.pending')))


def run(argv=None):
    p=argparse.ArgumentParser(); p.add_argument('db');p.add_argument('action');p.add_argument('producer');p.add_argument('token',nargs='?');a=p.parse_args(argv)
    request=request_for(a.db,a.action,a.producer,a.token)
    # The controller task waits one minute before restarting. Give an existing
    # ticket time to drain. Only a completion may be reconciled after a lost reply.
    try:
        response=client('AWAC-Workers',request,timeout=120 if a.action=='leave' else 10)
    except (OSError, ValueError):
        if a.action == 'leave':
            defer_release(a.producer, a.token)
            print('Completion queued for HLV retry: '+a.producer,file=sys.stderr)
        raise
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
