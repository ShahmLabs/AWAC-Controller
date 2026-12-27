"""Read-only topology and proposed cutover verification. Never executes Docker mutations."""
import json, sys
SHARED='homelab-network'
PRIVATE='awac-ollama-private'
BACKEND='/ollama'
GATEWAY='/awac-gateway'
ALIASES={'ollama','local-ollama'}

def validate(report, target=False):
    if report.get('errors') != []: raise ValueError('Incomplete topology evidence')
    rows=report['containers']; names=[r['name'] for r in rows]
    if len(names)!=len(set(names)): raise ValueError('Duplicate containers')
    by=dict(zip(names,rows))
    expected=GATEWAY if target else BACKEND
    # Consumers may be recreated independently. Check every present endpoint below.
    required=(BACKEND,GATEWAY) if target else (BACKEND,'/open-webui','/photoprism','/local-nginx-proxy-manager')
    for name in required:
        if name not in by: raise ValueError('Missing '+name)
    def nets(row): return {n['name']:set(n.get('aliases') or []) for n in row['networks']}
    def published(row): return [(port,x['HostIp'],x['HostPort']) for port,bindings in (row.get('ports') or {}).items() for x in (bindings or [])]
    if nets(by[expected]).get(SHARED,set()) & ALIASES != ALIASES: raise ValueError('Public alias mismatch')
    expected_ports={('11434/tcp','127.0.0.1','11434')}
    if target: expected_ports.add(('11435/tcp','127.0.0.1','11435'))
    actual_ports=published(by[expected])
    if set(actual_ports)!=expected_ports or len(actual_ports)!=len(expected_ports): raise ValueError('Public port mismatch')
    for name,row in by.items():
        if name != expected and nets(row).get(SHARED,set()) & ALIASES: raise ValueError('Alias bypass: '+name)
        if name != expected and any(p[2] in ({'11434','11435'} if target else {'11434'}) for p in published(row)): raise ValueError('Port bypass: '+name)
    if target:
        if set(nets(by[BACKEND])) != {PRIVATE} or published(by[BACKEND]): raise ValueError('Backend exposed')
        if set(nets(by[GATEWAY])) != {SHARED,PRIVATE}: raise ValueError('Gateway network mismatch')
        if {name for name,row in by.items() if PRIVATE in nets(row)} != {BACKEND,GATEWAY}: raise ValueError('Unexpected private network member')
    elif set(nets(by[BACKEND])) != {SHARED} or GATEWAY in by: raise ValueError('Baseline changed')
    return {'phase':'target' if target else 'baseline','containers':len(rows),'status':'PASS','limitations':'Metadata only; does not prove reachability, isolation or GPU ownership'}
if __name__=='__main__':
    with open(sys.argv[1],encoding='utf-8-sig') as f: print(json.dumps(validate(json.load(f), '--target' in sys.argv[2:]),indent=2))
