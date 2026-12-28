"""Authenticated pipe worker requests, separate from controller mode operations."""
import re
PRODUCERS={'photoprism':'photoprism','hevc':'hevc','hevc-validation':'hevc','nextcloud-hevc':'hevc'}
class WorkerDispatch:
    def __init__(self,host,boundaries,identities):
        self.host,self.boundaries=host,boundaries
        self.identities=frozenset(identities)
        if set(boundaries)!={'photoprism','hevc'}: raise ValueError('Unexpected boundaries')
    def dispatch(self,identity,request):
        if not isinstance(request,dict) or request.get('action') not in ('worker-enter','worker-leave'):
            return self.host.dispatch(identity,request)
        if identity not in self.identities: raise PermissionError('Producer identity denied')
        action=request['action']; producer=request.get('producer')
        if not isinstance(producer,str) or producer not in PRODUCERS: raise PermissionError('Producer denied')
        boundary=self.boundaries[PRODUCERS[producer]]
        if action=='worker-enter':
            if set(request)!={'action','producer'}: raise ValueError('Invalid request')
            try: return {'admitted':True,'token':boundary.enter(producer)}
            except PermissionError: return {'admitted':False}
        if set(request)!={'action','producer','token'} or not isinstance(request['token'],str) or not re.fullmatch('[0-9a-f]{32}',request['token']): raise ValueError('Invalid ticket')
        boundary.leave(request['token'],producer); return {'released':True}
