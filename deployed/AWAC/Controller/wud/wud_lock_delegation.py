"""Windows lock evidence for a dispatcher-owned Schema 2 transaction.
No lock acquisition or mutation permission. WUD signs the handle delegation;
AWAC verifies the live OS handles, process identities and sharing conflicts.
"""
import os, ctypes as C, time
from ctypes import wintypes as W
from pathlib import Path
from win_pipe import API
from wud_schema2 import require,fields

LOCKS=('manual-bridge/worker.lock','coordinator.lock','managed-update.lock')

def check_delegation(records,row,probe,clock=time.time):
    body,h=records.read('awac-lock-v2.json','wud-awac-lock-v2')
    fields(body,'schema transaction service generation approval candidate fence issued expires locks')
    require(type(body['schema']) is int and body['schema']==2,'lock schema')
    for k in ('transaction','service','generation','approval','candidate','fence'):
        require(body[k]==row[k],'lock binding')
    require(type(body['issued']) is int and type(body['expires']) is int and body['issued']<=clock()<body['expires'] and 0<body['expires']-body['issued']<=30,'lock delegation expired')
    require(isinstance(body['locks'],list) and len(body['locks'])==3,'lock count')
    for expected,entry in zip(LOCKS,body['locks']):
        fields(entry,'path pid handle created')
        require(entry['path']==expected and all(type(entry[k]) is int and entry[k]>0 for k in ('pid','handle','created')),'lock order or identity')
        require(probe(records.root/expected,entry) is True,'live lock verification failed')
    require(records.read('awac-lock-v2.json','wud-awac-lock-v2')[1]==h,'lock delegation changed')
    return h

class WindowsLockProbe:
    def __call__(self,path,entry):
        if os.name!='nt':raise OSError('Windows lock evidence required')
        a=API(); k=a.k; H=W.HANDLE; D=W.DWORD; B=W.BOOL; P=C.c_void_p
        def bind(n,ret,args):
            f=getattr(k,n);f.restype=ret;f.argtypes=args;return f
        op=bind('OpenProcess',H,[D,B,D]);dup=bind('DuplicateHandle',B,[H,H,H,C.POINTER(H),D,B,D]);times=bind('GetProcessTimes',B,[H,*([C.POINTER(W.FILETIME)]*4)])
        final=bind('GetFinalPathNameByHandleW',D,[H,W.LPWSTR,D,D]);kind=bind('GetFileType',D,[H]);wait=bind('WaitForSingleObject',D,[H,D])
        proc=op(0x0040|0x1000|0x100000,False,entry['pid'])
        a.check(proc); token=H(); handle=H()
        try:
            a.check(a.OpenProcessToken(proc,8,C.byref(token)))
            require(a.token_sid(token)=='S-1-5-18','WUD lock owner must be SYSTEM')
            ft=[W.FILETIME() for _ in range(4)];a.check(times(proc,*[C.byref(t) for t in ft]))
            require(((ft[0].dwHighDateTime<<32)|ft[0].dwLowDateTime)==entry['created'],'process creation mismatch')
            require(wait(proc,0)==258,'lock process exited')
            a.check(dup(proc,H(entry['handle']),a.GetCurrentProcess(),C.byref(handle),0,False,2))
            require(kind(handle)==1,'lock handle is not a disk file')
            buf=C.create_unicode_buffer(32768);n=final(handle,buf,len(buf),0)
            require(0<n<len(buf),'cannot resolve lock handle')
            actual=buf.value
            if actual.startswith('\\\\?\\'):actual=actual[4:]
            require(os.path.normcase(os.path.abspath(actual))==os.path.normcase(os.path.abspath(path)),'lock handle path mismatch')
            # Never create/acquire a missing lock. Probe only existing file sharing.
            other=a.CreateFileW(str(path),0xC0000000,0,None,3,0x80,None)
            if other!=C.c_void_p(-1).value:
                a.CloseHandle(other);return False
            require(C.get_last_error()==32,'lock sharing conflict not proven')
            return wait(proc,0)==258
        finally:
            if handle.value:a.CloseHandle(handle)
            if token.value:a.CloseHandle(token)
            a.CloseHandle(proc)
