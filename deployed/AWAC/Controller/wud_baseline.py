"""Controller-owned image baseline, committed with the terminal reservation.
Read only on startup. Never infer a trusted image from the live container.
Registry and local image transitions require independently verified provenance.
"""
import sqlite3,json,hashlib
from pathlib import Path
from contextlib import closing
from wud_schema2 import fields,sha,identifier,require,digest,strict_json,file_bytes,verify_candidate,SERVICES

def accepted(state,service='ollama'):
    path=Path(state)/'wud-reservations.db'
    if not path.exists():return None
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('BEGIN')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='image_baseline'").fetchone():return None
        row=db.execute('SELECT body FROM image_baseline WHERE service=?',(service,)).fetchone()
        if row is None:return None
        a=strict_json(row[0].encode());fields(a,'service transaction image original_baseline_sha256 receipt projection_sha256')
        require(a['service']==service and service in SERVICES and identifier(a['transaction']) and all(sha(a[k]) for k in ('image','original_baseline_sha256','receipt','projection_sha256')),'invalid committed image baseline')
        done=db.execute('SELECT body FROM completed WHERE transaction_id=?',(a['transaction'],)).fetchone()
        require(done is not None,'baseline without completion')
        result=strict_json(done[0].encode());require(result['phase']=='Released' and result['receipt_sha256']==a['receipt'] and result.get('baseline_sha256')==digest(a),'baseline completion mismatch')
        return a

def expected_projection(state,service):
    raw=file_bytes(Path(state)/'wud-strict-baseline.json');h=hashlib.sha256(raw).hexdigest();e=strict_json(raw)[service]
    a=accepted(state,service)
    if a:
        require(a['original_baseline_sha256']==h and a['projection_sha256']==digest(e['projection']),'protected baseline drift')
        e=dict(e,image=a['image'])
    return e,h

def transition(reader,row,candidate,receipt):
    service=row['service']
    verify_candidate(service,candidate)
    require(digest(candidate)==row['candidate'],'candidate binding')
    expected,h=expected_projection(reader.state,service)
    prior={'projection_sha256':digest(expected['projection']),'image':'sha256:'+expected['image'],'baseline_sha256':h,'mutation_authorized':False}
    require(digest(prior)==row['baseline'],'original baseline drift')
    require(candidate['image']!=expected['image'],'candidate equals baseline')
    if candidate['kind']=='local':
        require(candidate['recovery']['image']==expected['image'],'local recovery baseline mismatch')
    observed=reader.strict(service,candidate_image=candidate['image'])
    require(observed==dict(prior,image='sha256:'+candidate['image']),'candidate topology drift')
    if candidate['kind']=='registry':
        verified=reader.verify_registry_candidate(candidate)
    else:
        verified=reader.verify_local_candidate(service,candidate,deployed=True)
        require(verified['candidate_sha256']==digest(candidate),'local candidate evidence mismatch')
    require(verified['verified'] is True and verified['image']=='sha256:'+candidate['image'],'candidate verification mismatch')
    return {'service':service,'transaction':row['transaction'],'image':candidate['image'],'original_baseline_sha256':h,'receipt':receipt,'projection_sha256':prior['projection_sha256']}
