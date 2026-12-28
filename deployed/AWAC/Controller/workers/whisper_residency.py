"""Release Whisper GPU process only after durable admission is closed and drained."""
import json, re, subprocess

class WhisperResidency:
    def __init__(self, boundary, project, network, runner=subprocess.run, name='local-whispersubs-gpu-worker', service='whisper-subs-worker'):
        self.boundary, self.project, self.network, self.runner = boundary, project, network, runner
        self.name, self.service = name, service
    def docker(self, *args):
        return self.runner(['docker.exe','--context','desktop-linux',*args], capture_output=True,text=True,check=True,timeout=30).stdout
    def inspect(self):
        rows=json.loads(self.docker('inspect',self.name))
        if len(rows)!=1: raise RuntimeError('Worker identity ambiguous')
        c=rows[0]; labels=c['Config']['Labels']; state=c['State']; ident=c['Id']
        if c['Name']!='/'+self.name or not re.fullmatch('[0-9a-f]{64}',ident) or labels.get('com.docker.compose.project')!=self.project or labels.get('com.docker.compose.service')!=self.service: raise RuntimeError('Worker identity drift')
        if set(c['NetworkSettings']['Networks'])!={self.network} or any((c['NetworkSettings'].get('Ports') or {}).values()) or c['HostConfig'].get('PortBindings'): raise RuntimeError('Worker isolation drift')
        if state.get('Restarting') or state.get('Paused') or state.get('Dead') or type(state.get('Running')) is not bool: raise RuntimeError('Worker state uncertain')
        if c['HostConfig']['RestartPolicy']['Name']!='unless-stopped': raise RuntimeError('Restart policy drift')
        return {'id':ident,'running':state['Running']}
    def snapshot(self): return self.inspect()
    def paused(self): return self.boundary.paused() is True and not self.inspect()['running']
    def pause(self):
        self.boundary.pause()
        if self.boundary.paused() is not True: raise RuntimeError('Outstanding WhisperSubs work')
        before=self.inspect()
        if before['running']: self.docker('stop','--time','10',before['id'])
        after=self.inspect()
        if after['id']!=before['id'] or after['running'] or self.boundary.paused() is not True: raise RuntimeError('GPU worker stop unverified')
    def restore(self,snapshot):
        if set(snapshot)!={'id','running'} or type(snapshot['running']) is not bool: raise ValueError('Invalid snapshot')
        if self.boundary.paused() is not True: raise RuntimeError('Restore requires closed drained gate')
        current=self.inspect()
        if current['id']!=snapshot['id']: raise RuntimeError('Worker replaced during lease')
        if not snapshot['running'] and current['running']: raise RuntimeError('Unexpected worker start')
        if snapshot['running'] and not current['running']: self.docker('start',current['id'])
        if self.inspect()!=snapshot: raise RuntimeError('Worker restore unverified')
        # Controller opens admission separately after all restoration checks.
