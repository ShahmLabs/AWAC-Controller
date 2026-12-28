"""Independent read-only Kuma evidence using the existing WUD monitor map."""
from wud_schema2 import file_bytes,strict_json,digest,require

class KumaEvidence:
    def __init__(self,reader):self.reader=reader
    def read(self,service):
        raw=file_bytes(self.reader.wud/'kuma-verification-policy.json')
        policy=strict_json(raw);ids=policy[service]['Monitors']
        require(isinstance(ids,list) and 0<len(ids)<=32 and all(type(i) is int and i>0 for i in ids) and len(set(ids))==len(ids),'invalid Kuma monitor mapping')
        sql="SELECT m.id,m.active,m.interval,h.id AS heartbeat_id,h.status,ROUND((julianday('now')-julianday(h.time))*86400) AS age_seconds FROM monitor m LEFT JOIN heartbeat h ON h.id=(SELECT MAX(x.id) FROM heartbeat x WHERE x.monitor_id=m.id) WHERE m.id IN ("+','.join(map(str,ids))+");"
        rows=self.reader.docker('exec','local-uptime-kuma','sqlite3','-readonly','-json','/app/data/kuma.db',sql)
        require(len(rows)==len(ids) and {r['id'] for r in rows}==set(ids),'missing or duplicate monitor evidence')
        require(all(type(r['heartbeat_id']) is int and r['heartbeat_id']>0 for r in rows),'missing heartbeat identity')
        require(file_bytes(self.reader.wud/'kuma-verification-policy.json')==raw,'monitor mapping changed')
        return {'policy':digest(policy[service]),'rows':rows}
    def baseline(self,service):
        r=self.read(service)
        return {'policy':r['policy'],'heartbeats':{str(x['id']):x['heartbeat_id'] for x in r['rows']}}
    def fresh(self,service,baseline):
        r=self.read(service)
        require(r['policy']==baseline['policy'] and {str(x['id']) for x in r['rows']}==set(baseline['heartbeats']),'monitor mapping drift')
        for x in r['rows']:
            require(x['active']==1 and x['status']==1 and type(x['interval']) is int and x['interval']>0 and isinstance(x['age_seconds'],(int,float)) and -5<=x['age_seconds']<=max(180,x['interval']+60),'Kuma health not fresh UP')
            require(x['heartbeat_id']>baseline['heartbeats'][str(x['id'])],'heartbeat did not advance')
        return digest(r)
