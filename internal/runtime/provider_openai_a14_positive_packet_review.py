"""Private synthetic review bundle, reconstructs the exact independently pinned A14 request.
No external transport, no arbitrary tool invocation, no worker-supplied authority.
"""
from dataclasses import asdict
from base64 import b64encode,b64decode
from hashlib import sha256
import os,stat,fcntl
from internal.runtime.provider_broker_process_proposal import _parse,_wire
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.role_execution import Authority,ExecutionKey,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_envelope import RoleJob,ArtifactInput,Handoff
from internal.skills.openai_transport import _payload

MAX_BUNDLE=1048576
MAX_HANDOFF=384000
BUNDLE_FILE='smarton-disposable-openai-reviewed-a14-bundle'

def need(ok):
    if not ok:raise ValueError('review packet unavailable')

def enc(value):
    need(type(value) is bytes)
    return b64encode(value).decode('ascii')

def dec(value):
    need(type(value) is str)
    raw=b64decode(value,validate=True);need(enc(raw)==value);return raw

def fixture_bundle(authority,request,manifest,content):
    need(type(authority) is Authority and type(manifest) is bytes and type(content) is dict)
    return {'authority':asdict(authority),'manifest':enc(manifest),'content':{k:enc(v) for k,v in content.items()},
      'evidence':[dict(asdict(e),content=enc(e.content)) for e in request.evidence]}

def reconstruct(raw,b,clock):
    packet=_parse(raw,MAX_BUNDLE)
    need(set(packet)=={'authority','manifest','content','evidence'})
    v=dict(packet['authority']);key=ExecutionKey(**v.pop('key'));job=v.pop('role_job')
    need(type(job) is dict and set(job)=={'tenant','inputs','handoffs','actor_id'})
    role_job=RoleJob(job['tenant'],tuple(ArtifactInput(**x) for x in job['inputs']),tuple(Handoff(**x) for x in job['handoffs']),job['actor_id'])
    a=Authority(key=key,role_job=role_job,**v)
    need(key==ExecutionKey(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation)
      and a.policy_version=='role-artifact-v2' and (a.role,a.provider,a.model,a.route)==('A14','openai','gpt-approved-test','gpt-primary'))
    manifest=dec(packet['manifest']);content={k:dec(v) for k,v in packet['content'].items()}
    ev=[ApprovedEvidence(**dict(x,content=dec(x['content']))) for x in packet['evidence']]
    need(len(ev)==len(role_job.inputs) and len({x.artifact_id for x in ev})==len(ev))
    by_id={x.artifact_id:x for x in ev}
    coord=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},
      current=lambda _:a,evidence=lambda k,x:by_id.get(x) if k==key else None,
      claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,clock=clock,
      enable_role_artifact_v2=True,provider='openai')
    coord._check(key,a)
    policy,req=coord._prepare(key,a)
    need(req.request_sha256==b.request_sha256 and sha256(_payload(req)).hexdigest()==b.payload_sha256
         and exact_request_shape_sha256(req)==b.request_shape_sha256 and req.deadline>=b.expires_at)
    return policy,req

def write_handoff(fd,raw,permit_values,response):
    # Root supervisor's inherited write-only, private, empty sink, not worker IPC.
    info=os.fstat(fd)
    need(fd==6 and stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and info.st_size==0
         and stat.S_IMODE(info.st_mode)==0o600 and (fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_WRONLY)
    need(sha256(raw).hexdigest()==response.evidence.response_sha256)
    event={'kind':'managed-a14-response-review-v1','raw':enc(raw),'permit':list(permit_values),
      'request_sha256':response.evidence.request_sha256,'response_sha256':response.evidence.response_sha256,
      'normalized_sha256':response.normalized_sha256}
    wire=_wire(event);need(0<len(wire)<=MAX_HANDOFF)
    while wire:
        n=os.write(fd,wire);need(n>0);wire=wire[n:]
    os.fsync(fd)
