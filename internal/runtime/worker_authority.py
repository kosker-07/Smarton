"""Restricted actual MVP A13 strategy-insights worker. No generic plugin.

The fixed secret plan is a trusted administrator input, not browser or
model data. 014/015 independently approved repositories must be installed.
"""
import json,os,re,stat,time,secrets
from pathlib import Path
from hashlib import sha256
from internal.runtime.worker import QueueWorker,WorkerScope
from internal.queue.postgres import PostgresQueue
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_execution import (RoleExecutionCoordinator,REVIEWED_MANIFEST,ApprovedEvidence,State,Usage)
from internal.runtime.a13_promotion import A13Promotion
from internal.runtime.a13_claim import A13Claim

_SAFE=re.compile(r"[A-Za-z0-9_-]{1,96}",re.ASCII)
_HEX=re.compile(r"[a-f0-9]{64}",re.ASCII)
_ROOT=Path("/run/secrets")
_DRAFT=Path("/var/lib/smarton/private-drafts")
_ROLES=("queue_runtime","queue_reviewer","role_attempt_runtime","production_usage_reviewer","a13_promotion_writer","a13_projection_writer",
        "ga4_strategy_reader")
_FILES={role:"smarton-"+role.replace("_","-")+"-dsn" for role in _ROLES}
_FILES["role_attempt_runtime"]="smarton-role-attempt-dsn"

def _fail():raise ValueError("worker authority unavailable")
def _digest(raw):return sha256(raw).hexdigest()
def _json(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def _object(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs):_fail()
    return d
def _parse(raw):return json.loads(raw,object_pairs_hook=_object,parse_constant=lambda _: _fail())
def _int(x,lo,hi):return type(x) is int and lo<=x<=hi
def _hex(x):return type(x) is str and bool(_HEX.fullmatch(x))
def _safe(x):return type(x) is str and bool(_SAFE.fullmatch(x))

def read_secret(path,limit=65536):
    # Root-owned immutable secret mounts only, no symlinks, no process write,
    # no world-readable plaintext. A trusted provisioner controls permissions.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o027 or not 0<s.st_size<=limit:_fail()
        data=os.read(fd,limit+1)
        if len(data)!=s.st_size:_fail()
        return data
    finally:os.close(fd)

class PrivateDraftStore:
    """Worker-owned durable private volume; content-addressed no overwrite."""
    def __init__(self,path):
        self.path=Path(path)
        self._dir=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        s=os.fstat(self._dir)
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
            os.close(self._dir);_fail()
    def close(self):os.close(self._dir)
    def _name(self,key,digest):
        if not _hex(digest):_fail()
        return _digest(_json([key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation,digest]))+".json"
    def contains(self,key,digest):
        try:
            fd=os.open(self._name(key,digest),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self._dir)
            try:
                s=os.fstat(fd)
                return (stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600
                    and 0<s.st_size<=65536 and _digest(os.read(fd,65537))==digest)
            finally:os.close(fd)
        except OSError:return False
    def put(self,key,digest,data):
        if type(data) is not bytes or not 0<len(data)<=65536 or _digest(data)!=digest:_fail()
        name=self._name(key,digest);tmp=".tmp-"+secrets.token_hex(16)
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self._dir)
        try:
            with os.fdopen(fd,"wb") as out:
                out.write(data);out.flush();os.fsync(out.fileno())
            try:os.link(tmp,name,src_dir_fd=self._dir,dst_dir_fd=self._dir,follow_symlinks=False)
            except FileExistsError:
                if not self.contains(key,digest):_fail()
            os.fsync(self._dir)
            return self.contains(key,digest)
        finally:os.unlink(tmp,dir_fd=self._dir);os.fsync(self._dir)

def _plan(raw,scope):
    d=_parse(raw)
    fields={"mode","tenant","subject","actor","job","database","expires_at","scope_grant_id","model","cap_microusd",
      "configuration_sha256","payload_sha256","approved_input_tokens","input_rate","output_rate","max_output_tokens",
      "credential_ref","ga4_account","ga4_receipt_sha","ga4_day","ga4_sessions","ga4_asof","inputs"}
    if type(d) is not dict or d.keys()!=fields or d["mode"]!="customer_api_key" or (d["tenant"],d["subject"],d["actor"])!=(scope.tenant,scope.subject,scope.actor):_fail()
    if not all(_safe(d[k]) for k in ("job","database","scope_grant_id","credential_ref","ga4_account")) or len(d["job"])>64 or not d["credential_ref"].startswith("ref-"):_fail()
    if (not isinstance(d["model"],str) or not re.fullmatch(r"gpt-[A-Za-z0-9._-]{1,72}",d["model"]) or d["model"].startswith("gpt-fixture")
        or not all(_hex(d[k]) for k in ("configuration_sha256","payload_sha256","ga4_receipt_sha")) or
        not all(_int(d[k],1,10**12) for k in ("cap_microusd","input_rate","output_rate")) or
        not all(_int(d[k],1,100000) for k in ("approved_input_tokens","max_output_tokens")) or
        not _int(d["expires_at"],int(time.time())+16,253402300799) or
        not _int(d["ga4_sessions"],0,2**53-1) or type(d["ga4_asof"]) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",d["ga4_asof"]) or not isinstance(d["ga4_day"],str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",d["ga4_day"])):_fail()
    if (d["approved_input_tokens"]*d["input_rate"]+d["max_output_tokens"]*d["output_rate"]+999999)//1000000>d["cap_microusd"]:_fail()
    expected={"authorized_aggregate_marketing_results":"AUTHORIZED_AGGREGATE","metric_definitions":"VERIFIED_JOB_INPUT","matching_currency_period":"VERIFIED_JOB_INPUT"}
    if type(d["inputs"]) is not list or len(d["inputs"])!=3:_fail()
    for v in d["inputs"]:
        if type(v) is not dict or v.keys()!={"id","kind","sha256"} or not _safe(v["id"]) or not _hex(v["sha256"]) or v["kind"] not in expected:_fail()
    if {v["kind"] for v in d["inputs"]}!=set(expected) or len({v["id"] for v in d["inputs"]})!=3:_fail()
    return d

def _reviewed():
    root=Path(__file__).resolve().parents[1]/"skills"
    directory=root/"static_envelope_review"
    manifest=(directory/"manifest.json").read_bytes()
    if _digest(manifest)!=REVIEWED_MANIFEST:_fail()
    content={}
    for e in _parse(manifest)["skills"]:
        for p in (root/"candidates"/(e["skill"]+".json"),root/"candidates"/(e["skill"]+".envelope.json"),directory/(e["roles"][0]+".receipt.json")):
            raw=p.read_bytes();content[_digest(raw)]=raw
    return manifest,content

def create_authorized_worker(scope,paths):
    # No fallback to fixture-only modules or grants.
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector
    from internal.skills.role_attempts import RoleAttemptRepository
    from internal.skills.openai_transport import OpenAIResponsesTransport
    from internal.skills.production_receipt import ProductionUsageReviewer
    from internal.connectors.ga4_live import GA4StrategyReader
    from internal.vault.customer_keys import load_delivery_configuration,load_master_key,VaultCipher,TenantKeyResolver
    from internal.skills.role_execution import ExecutionKey
    vc=load_delivery_configuration(os.environ)
    if not vc.customer_key_enabled:_fail()
    load_master_key(vc.encryption_key_version)
    cipher=VaultCipher(load_master_key,vc.encryption_key_version)
    if type(scope) is not WorkerScope or not callable(getattr(RoleAttemptRepository,"reverify_dispatch",None)) or not callable(getattr(GA4StrategyReader,"read",None)):_fail()
    plan_path=paths["smarton-provider-authorization"]
    raw=read_secret(plan_path)
    d=_plan(raw,scope)
    def config(role):
        value=conninfo_to_dict(read_secret(_ROOT/_FILES[role],4096).decode("utf-8"))
        if set(value)-{"host","port","dbname","user","password","sslmode","sslrootcert","connect_timeout"} or value.get("user")!=role or value.get("dbname")!=d["database"] or value.get("sslmode")!="verify-full" or not value.get("password") or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",value.get("host","")) or value.get("sslrootcert") not in ("/etc/ssl/certs/ca-certificates.crt","/run/secrets/smarton-db-ca.pem") or value.get("connect_timeout","3") not in ("2","3","4","5"):_fail()
        if "port" in value and (not value["port"].isdigit() or not 1<=int(value["port"])<=65535):_fail()
        return {**value,"connect_timeout":value.get("connect_timeout","3")}
    configs={r:config(r) for r in _ROLES}
    if len({(c["host"],c.get("port","5432"),c["dbname"]) for c in configs.values()})!=1 or len({c["password"] for c in configs.values()})!=len(configs):_fail()
    def factory(role):return lambda:psycopg.connect(**configs[role],autocommit=False)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    store=PrivateDraftStore(_DRAFT)
    inputs={};refs=[]
    provenance={"authorized_aggregate_marketing_results":"AUTHORIZED_AGGREGATE","metric_definitions":"VERIFIED_JOB_INPUT","matching_currency_period":"VERIFIED_JOB_INPUT"}
    for v in d["inputs"]:
        content=read_secret(_ROOT/("smarton-evidence-"+v["id"]),16384)
        if _digest(content)!=v["sha256"]:_fail()
        content.decode("utf-8")
        inputs[v["id"]]=content
        refs.append(ArtifactInput(v["id"],scope.tenant,v["kind"],v["sha256"],provenance[v["kind"]],None,True))
    ga4_ref=next(r for r in refs if r.kind=="authorized_aggregate_marketing_results")
    # Actual GA4 author independently records observation; this worker
    # cannot call GA4 or fabricate provenance. Exact receipt must be read
    # with fresh grant and current A13 lease through its restricted authority.
    expected_ga4={"provider":"GA4 Data API","quality":"observed_not_final",
                  "day":d["ga4_day"],"asOf":d["ga4_asof"],"sessions":d["ga4_sessions"],"receiptSha":d["ga4_receipt_sha"]}
    if _parse(inputs[ga4_ref.id])!=expected_ga4 or inputs[ga4_ref.id]!=_json(expected_ga4):_fail()
    ga4=GA4StrategyReader(factory("ga4_strategy_reader"),expected_database=d["database"])
    manifest,content=_reviewed()
    job=RoleJob(scope.tenant,tuple(refs),(),scope.actor)
    def ready():
        if time.time()>=d["expires_at"] or read_secret(plan_path)!=raw or not promotion.ready() or not claim_authority.ready() or not collector.ready():return False
        # Metadata only before lease; the key itself is inaccessible until
        # exact consumed PRESEND and can never be read for readiness.
        k=ExecutionKey(scope.tenant,scope.subject,d["job"],scope.actor,1)
        rr=RoleAttemptRepository(factory("role_attempt_runtime"),k,lambda _:job,expected_database=d["database"],production_mode=True)
        return TenantKeyResolver(rr,cipher,k,mode=vc.mode,delivery_authorized=vc.delivery_authorized).ready(d["credential_ref"],d["configuration_sha256"])
    def ga4_current(key):
        if not ready():return False
        result=ga4.read(key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation,d["ga4_account"],d["ga4_receipt_sha"])
        return type(result) is dict and _json(result)==_json(expected_ga4)
    claim_authority=A13Claim(factory("role_attempt_runtime"),scope=scope,job_key=d["job"],scope_grant_id=d["scope_grant_id"],credential_ref=d["credential_ref"],configuration_sha256=d["configuration_sha256"],expected_database=d["database"])
    collector=PrivateA13ProjectionCollector(factory("a13_projection_writer"),expected_database=d["database"],private_directory=_DRAFT,require_source_lineage=True)
    promotion=A13Promotion(factory("a13_promotion_writer"),expected_database=d["database"],private_store=store,authority_current=ga4_current,ga4_account=d["ga4_account"],ga4_receipt_sha=d["ga4_receipt_sha"])
    def coordinator_for(key):
        repo=RoleAttemptRepository(factory("role_attempt_runtime"),key,lambda _:job,expected_database=d["database"],production_mode=True)
        resolver=TenantKeyResolver(repo,cipher,key,mode=vc.mode,delivery_authorized=vc.delivery_authorized)
        def credential(ref,configuration):
            if (ref,configuration)!=(d["credential_ref"],d["configuration_sha256"]):return None
            return resolver(ref,configuration)
        def current(k):return repo.current(k) if ga4_current(k) else None
        authority=current(key)
        if (authority is None or authority.role!="A13" or authority.skill!="marketing-attribution" or authority.skill_sha256!="e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80" or authority.envelope_sha256!="3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da" or authority.scope_grant_id!=d["scope_grant_id"]
            or authority.model!=d["model"] or authority.reserved_microusd>d["cap_microusd"] or authority.max_output_tokens!=d["max_output_tokens"]
            or authority.max_input_tokens<d["approved_input_tokens"] or key.job_id!=d["job"]):return None
        def cost(ev):
            if ev.configuration_sha256!=d["configuration_sha256"] or ev.payload_sha256!=d["payload_sha256"] or ev.model!=d["model"]:return None
            value=(ev.input_tokens*d["input_rate"]+ev.output_tokens*d["output_rate"]+999999)//1000000
            return Usage(ev.input_tokens,ev.output_tokens,value) if value<=d["cap_microusd"] else None
        def exact_tokens(body,model,configuration):
            # Insist on independently pre-counted exact authorized payload
            # rather than guessing provider token count from character length.
            if (_digest(body),model,configuration)!=(d["payload_sha256"],d["model"],d["configuration_sha256"]):_fail()
            return d["approved_input_tokens"]
        def exact_permit(permit):
            return (permit is not None and permit.configuration_sha256==d["configuration_sha256"]
                and permit.credential_ref==d["credential_ref"]
                and permit.owner_cap_microusd==d["cap_microusd"]
                and permit.approved_input_tokens==d["approved_input_tokens"]
                and permit.input_rate_microusd_per_million==d["input_rate"]
                and permit.output_rate_microusd_per_million==d["output_rate"])
        def consume(req,digest):
            if not ga4_current(key) or digest!=d["payload_sha256"]:return None
            permit=repo.consume_dispatch(req,digest)
            return permit if exact_permit(permit) else None
        def reverify(req,digest):
            if not ga4_current(key):return None
            permit=repo.reverify_dispatch(req,digest)
            return permit if exact_permit(permit) else None
        transport=OpenAIResponsesTransport(consume_permit=consume,reverify_permit=reverify,
            resolve_credential=credential,verify_usage=ProductionUsageReviewer(factory("production_usage_reviewer"),key,cost,expected_database=d["database"]),
            token_count=exact_tokens,allowed_models=frozenset({d["model"]}),enabled=True)
        def evidence(k,id_value):
            r=next(x for x in refs if x.id==id_value)
            return ApprovedEvidence(k.tenant,r.id,r.digest,inputs[id_value],True,"openai",d["scope_grant_id"])
        def finish(claim,binding,completion):
            state=repo.finish(claim,binding,completion)
            if state is State.REVIEW_PENDING:
                if not store.put(key,completion.output_sha256,completion.output_bytes):return None
            return state
        return RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
            model_routes={"gpt-primary":frozenset({d["model"]})},current=current,evidence=evidence,
            claim=repo.claim,finish=finish,transport=transport,audit=repo.audit)
    return QueueWorker(queue,scope,ready=ready,coordinator_for=coordinator_for,atomic_promote=promotion.promote,job_key=d["job"],authorized_claim=claim_authority.claim,projection_collect=collector.collect)
