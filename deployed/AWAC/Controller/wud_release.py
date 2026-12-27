"""Two-phase release. WUD owns breaker creation and clearance; AWAC never removes it."""
from wud_schema2 import fields,require,sha,digest

def protection(records,row,proof,clock):
    body,h=records.read('awac-guard-v2.json','wud-awac-guard-v2')
    fields(body,'schema transaction service generation fence terminal receipt breaker')
    require(type(body['schema']) is int and body['schema']==2,'guard schema')
    for k in ('transaction','service','generation','fence'):require(body[k]==row[k],'guard binding')
    require(body['terminal']==proof[1] and body['receipt']==proof[2] and sha(body['breaker']),'guard receipt binding')
    if row['phase']=='RestoredPendingRelease':
        require(row['guard']==h and row['terminal']==proof[1] and row['receipt']==proof[2],'prepared evidence drift')
        b=records.breaker()
        if b['present']:
            require(b.get('sha256')==body['breaker'],'breaker changed')
            return h,None
        release,rh=records.read('awac-release-v2.json','wud-awac-release-v2')
        fields(release,'schema transaction service generation fence prepared guard terminal receipt issued expires')
        require(type(release['schema']) is int and release['schema']==2,'release schema')
        for k in ('transaction','service','generation','fence','terminal','receipt'):require(release[k]==row[k],'release binding')
        require(release['prepared']==digest(row) and release['guard']==h,'prepared digest mismatch')
        now=clock();require(type(release['issued']) is int and type(release['expires']) is int and release['issued']<=now<release['expires'] and 0<release['expires']-release['issued']<=300,'release expired')
        return h,rh
    b=records.breaker();require(b['present'] and b.get('sha256')==body['breaker'],'transaction breaker not active')
    return h,None

def pending(journal,row,proof,guard,baseline,kuma):
    new=dict(row,phase='RestoredPendingRelease',terminal=proof[1],receipt=proof[2],guard=guard,prepared_baseline=digest(baseline) if baseline is not None else None,prepared_kuma=kuma)
    journal.replace(row,new)
    return response(new)

def response(row):
    return {'transaction':row['transaction'],'phase':'RestoredPendingRelease','prepared_sha256':digest(row),'mutation_authorized':False,'admissions_must_remain_closed':True}
