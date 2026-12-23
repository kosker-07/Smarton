"""Exact reviewed private Docker DB metadata, no environment or mount data emitted."""
import json,re,sys
from pathlib import Path
P='smarton-owner-local-075'; S='smarton-owner-local-074-db'; N=P+'_database'; V=P+'_local-db-data'
def need(v):
    if not v:raise ValueError('owner-local DB target HOLD')
def verify(d,root,repo,db,image,network):
    need(re.fullmatch(r'[a-f0-9]{64}',db) and re.fullmatch(r'sha256:[a-f0-9]{64}',image) and re.fullmatch(r'[a-f0-9]{64}',network))
    h=d['HostConfig']; c=d['Config']; n=d['NetworkSettings']; state=d['State']; labels=c['Labels']
    need(d['Id']==db and d['Image']==image and state['Running'] is True and state['Health']['Status']=='healthy' and labels['com.docker.compose.project']==P and labels['com.docker.compose.service']==S)
    need(h['NetworkMode']==N and set(n['Networks'])=={N} and n['Networks'][N]['NetworkID']==network and h['Privileged'] is False and not h['PortBindings'] and not any((n.get('Ports') or {}).values()) and not h.get('Devices') and not h.get('DeviceRequests') and h.get('PidMode') in ('','private',None) and h.get('IpcMode') in ('','private','none',None))
    env=dict(x.split('=',1) for x in c['Env']);need(env.get('POSTGRES_USER')=='smarton_local_074_admin' and env.get('POSTGRES_DB')=='smarton_owner_local_074' and env.get('POSTGRES_PASSWORD_FILE')=='/run/secrets/db-admin-password' and 'POSTGRES_PASSWORD' not in env)
    expected={'/deployment/pg-entry.sh':str(Path(repo)/'deploy/smarton/pg-entry.sh'),'/deployment/pg_hba.conf':str(Path(repo)/'deploy/smarton/pg_hba.owner-local-075.conf'),'/run/secrets':str(Path(root)/'db')}; got={}; volume=False
    for m in d['Mounts']:
        dst=m['Destination'];kind=m['Type']
        if kind=='volume':need(not volume and dst=='/var/lib/postgresql/data' and m['Name']==V and m['RW'] is True);volume=True
        elif kind=='bind':need(dst in expected and dst not in got and m['Source']==expected[dst] and m['RW'] is False and m.get('Propagation') in ('rprivate','private'));got[dst]=m['Source']
        elif kind=='tmpfs':need(dst=='/run/pg-tls' and not m.get('Source'))
        else:need(False)
    need(volume and got==expected and set((h.get('Tmpfs') or {}).keys())=={'/run/pg-tls'})
if __name__=='__main__':
    try:
        need(len(sys.argv)==6); raw=sys.stdin.buffer.read(1048577);need(len(raw)<=1048576); body=json.loads(raw);need(type(body)is list and len(body)==1);verify(body[0],*sys.argv[1:]); print('Exact reviewed owner-local DB topology verified; no existing database touched')
    except Exception:raise SystemExit('Owner-local DB topology HOLD') from None
