"""Prospective actual corrected115 native chain fixture handoff.

No accepted-history write, no owner decision, no provider or credential
access. Existing independent actors must install real source/config approval,
then sign the exact manifest ONCE on a fresh actual native request before its
first claim. Existing A01-only signed proof cannot be repurposed.
"""
from dataclasses import asdict,dataclass
from contextlib import contextmanager
from hashlib import sha256
import os,re,stat,tempfile,time
from pathlib import Path
from psycopg.types.json import Jsonb
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey,_json

STAGES=("A01","A02","A13","A14","GM")
KINDS={"A01":"A01_competitor_profile","A02":"A02_market_matrix","A13":"A13_attribution_evidence","A14":"A14_performance_report"}
MODEL="gpt-approved-test"
BASE_KEYS=frozenset(("provider","model","config_sha","credential_ref","credential_generation","source_version_sha","purpose","cap_micro"))
def h(raw):return sha256(raw).hexdigest()
def _sha(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None
def _need(v):
    if not v:raise ValueError("native corrected115 chain handoff unavailable")
def _guard():
    _need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_NATIVE_CHAIN_DISPOSABLE_ONLY")=="yes")
def _admin(c):
    _need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
def _key(request,request_sha):
    _need(type(request) is str and re.fullmatch("[a-f0-9]{48}",request) is not None and _sha(request_sha) and h(request.encode())==request_sha)
def _configuration(cfg,tenant,now):
    _need(type(cfg) is OpenAIReviewedConfiguration and (cfg.tenant,cfg.provider,cfg.model)==(tenant,"openai",MODEL))
    _need(_sha(cfg.tokenizer_sha256) and _sha(cfg.pricing_sha256) and type(cfg.expires_at) is int and cfg.expires_at>now)
    _need(type(cfg.context_tokens) is int and type(cfg.max_output_tokens) is int and 1<=cfg.max_output_tokens<cfg.context_tokens<=100000)
    _need(all(type(x) is int and x>0 for x in (cfg.input_rate_microusd_per_million,cfg.output_rate_microusd_per_million)))
def assemble(*,tenant,a01,configurations,caps,markers,owner_cap,now):
    """Pure shape only, not a signature or source consent."""
    _need(type(tenant) is str and tenant and type(a01) is dict and set(a01)==BASE_KEYS|{"execution_plan_sha"})
    _need(type(configurations) is dict and set(configurations)==set(STAGES) and type(caps) is dict and set(caps)==set(STAGES))
    _need(type(markers) is dict and set(markers)==set(STAGES[1:]) and all(_sha(x) for x in markers.values()) and len(set(markers.values()))==4)
    _need(type(owner_cap) is int and 1<=owner_cap<=99999999 and all(type(x) is int and 1<=x<=99999999 for x in caps.values()) and sum(caps.values())<=owner_cap)
    _need((a01["provider"],a01["model"],a01["purpose"],a01["cap_micro"])==("openai",MODEL,"strategy-draft:A01",caps["A01"]))
    _need(_sha(a01["config_sha"]) and _sha(a01["source_version_sha"]) and _sha(a01["execution_plan_sha"]))
    ref,gen=a01["credential_ref"],a01["credential_generation"]
    _need(type(ref) is str and re.fullmatch("[A-Za-z0-9_-]{1,128}",ref) is not None and not ref.startswith("ref-unbound") and type(gen) is int and 1<=gen<=9007199254740991)
    for cfg in configurations.values():_configuration(cfg,tenant,now)
    _need(configurations["A01"].commitment()==a01["config_sha"])
    _need(configurations["GM"].context_tokens>=10000 and configurations["GM"].max_output_tokens>=1000)
    out={"A01":dict(a01)}
    for stage in STAGES[1:]:
        out[stage]=dict(provider="openai",model=MODEL,config_sha=configurations[stage].commitment(),credential_ref=ref,credential_generation=gen,
                        source_version_sha=markers[stage],purpose="strategy-draft:"+stage,cap_micro=caps[stage])
    return out

def prepare_manifest(*,admin,tenant,subject,request,request_sha,a01,execution,configurations,caps,owner_cap):
    """Read current actual native request and independently prepared config rows."""
    _guard();_key(request,request_sha)
    _need(type(execution) is dict and set(execution)=={"grant","provider"})
    with admin() as c:
        _admin(c)
        actual=c.execute("""SELECT x.stage,q.request_key,q.state,q.generation
          FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
          WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) AND encode(sha256(convert_to(r.request_key,'UTF8')),'hex')=%s""",
          (tenant,subject,request,request_sha)).fetchall()
        _need(len(actual)==5 and {r[0] for r in actual}==set(STAGES) and len({r[1] for r in actual})==5 and all(r[2:]==("PLANNED",0) for r in actual))
        j=next(r[1] for r in actual if r[0]=="A01")
        _need(c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,request)).fetchone()==(0,))
        _need(c.execute("SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE (tenant_id,subject)=(%s,%s) AND job_id=ANY(%s)",(tenant,subject,[r[1] for r in actual])).fetchone()==(0,))
        _need(c.execute("SELECT key_ref,generation,encryption_key_version FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active",(tenant,)).fetchall()==[(a01["credential_ref"],a01["credential_generation"],"fixture-v1")])
        _need(c.execute("""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)::text,'UTF8')),'hex')
          FROM snapshot_v1.a01_public_approval a JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id)
          WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1)""",(tenant,subject,j)).fetchone()==(a01["source_version_sha"],))
        _need(c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(execution),)).fetchone()==(a01["execution_plan_sha"],))
        now=c.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint").fetchone()[0]
        for cfg in configurations.values():
            _configuration(cfg,tenant,now)
            body=_json({"domain":"smarton-managed-openai-config-v1-review","configuration":asdict(cfg)}).decode("ascii")
            _need(c.execute("""SELECT count(*) FROM snapshot_v1.managed_openai_review_configuration x JOIN snapshot_v1.membership m
              ON (x.tenant_id,x.reviewed_by)=(m.tenant_id,m.subject)
              WHERE (x.tenant_id,x.configuration_sha,x.config_body)=(%s,%s,%s) AND m.active AND m.member_role='artifact_reviewer_A15'
              AND NOT EXISTS(SELECT FROM snapshot_v1.managed_openai_review_config_revoked r WHERE (r.tenant_id,r.configuration_sha)=(x.tenant_id,x.configuration_sha))""",
              (tenant,cfg.commitment(),body)).fetchone()==(1,))
        markers={role:c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,%s::text)::text,'UTF8')),'hex')",(tenant,subject,request,role)).fetchone()[0] for role in STAGES[1:]}
    return assemble(tenant=tenant,a01=a01,configurations=configurations,caps=caps,markers=markers,owner_cap=owner_cap,now=now)

def _read(store,key,digest):
    _need(type(store) is PrivateDraftStore and store.contains(key,digest))
    fd=os.open(store._name(key,digest),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=store._dir)
    try:
        a=os.fstat(fd);_need(stat.S_ISREG(a.st_mode) and (a.st_uid,stat.S_IMODE(a.st_mode),a.st_nlink)==(os.geteuid(),0o600,1) and 0<a.st_size<=65536)
        raw=os.pread(fd,65537,0);b=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        _need(ident(a)==ident(b) and len(raw)==a.st_size and h(raw)==digest)
        return raw,ident(a)
    finally:os.close(fd)

@dataclass(frozen=True,slots=True)
class Receipt:
    key:ExecutionKey
    digest:str
    review_id:str
    test_id:str
    identity:tuple

class AcceptedUpstreamCustody:
    """Fixture-local private storage; actual canonical accepted artifacts only."""
    def __init__(self,*,admin,tenant,subject,request,request_sha,manifest_sha):
        _guard();_key(request,request_sha);_need(_sha(manifest_sha))
        self.admin=admin;self.tenant=tenant;self.subject=subject;self.request=request;self.manifest_sha=manifest_sha
        self.folder=tempfile.TemporaryDirectory(prefix="smarton-current115-accepted-custody-")
        self.store=PrivateDraftStore(self.folder.name);self.rows={}
    def close(self):
        self.store.close();self.folder.cleanup()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def _receipt(self,stage,key,digest):
        _guard();_need(type(key) is ExecutionKey and (key.tenant,key.subject)==(self.tenant,self.subject) and _sha(digest) and stage in KINDS)
        with self.admin() as c:
            _admin(c)
            _need(c.execute("""SELECT count(*) FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s)
              AND m.expires_at>clock_timestamp() AND encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex')=%s AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked r WHERE (r.tenant_id,r.subject,r.request_key)=(m.tenant_id,m.subject,m.request_key))""",(self.tenant,self.subject,self.request,self.manifest_sha)).fetchone()==(1,))
            rows=c.execute("""SELECT v.receipt_id,e.receipt_id FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
             JOIN snapshot_v1.artifact_receipt a ON (q.tenant_id,q.subject,q.request_key,q.generation,q.producer,q.draft_sha256)=(a.tenant_id,a.job_subject,a.job_key,a.generation,a.actor_id,a.digest)
             JOIN snapshot_v1.artifact_receipt v ON (a.tenant_id,a.job_subject,a.job_key,a.generation,a.receipt_id,a.digest,a.actor_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer)
             JOIN snapshot_v1.artifact_receipt e ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)=(e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)
             JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
             JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
             JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
             WHERE (m.tenant_id,m.subject,m.request_key,m.stage,q.request_key,q.generation,q.producer,q.draft_sha256)=(%s,%s,%s,%s,%s,%s,%s,%s) AND q.state='ACCEPTED'
             AND a.kind=%s AND a.provenance='AGENT_ARTIFACT' AND a.actor_role=%s AND a.receipt_id='draft-'||a.digest
             AND v.actor_id=q.reviewer AND v.kind='A15_exact_artifact_verdict' AND v.provenance='INDEPENDENT_VERDICT' AND v.actor_role='A15' AND v.verdict='PASS'
             AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.actor_role='EVIDENCE'
             AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id)
             AND a.actor_id<>v.actor_id AND e.actor_id NOT IN (a.actor_id,v.actor_id)
             AND pm.active AND pm.member_role='artifact_producer_'||m.stage AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'""",
             (self.tenant,self.subject,self.request,stage,key.job_id,key.lease_generation,key.worker_actor,digest,KINDS[stage],stage)).fetchall()
            _need(len(rows)==1)
            _need(c.execute("""SELECT count(*) FROM snapshot_v1.role_attempt a JOIN snapshot_v1.production_dispatch d USING(tenant_id,subject,job_id,request_sha256)
              JOIN snapshot_v1.production_usage_receipt u ON (d.tenant_id,d.subject,d.job_id,d.request_sha256,d.payload_sha256,d.configuration_sha256)=(u.tenant_id,u.subject,u.job_id,u.request_sha256,u.payload_sha256,u.configuration_sha256)
              WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation,a.worker_actor,a.output_sha256)=(%s,%s,%s,%s,%s,%s) AND a.state='REVIEW_PENDING'
              AND u.reply_sha256=a.raw_reply_sha256 AND (a.input_tokens,a.output_tokens,a.cost_microusd)=(u.input_tokens,u.output_tokens,u.cost_microusd)""",(key.tenant,key.subject,key.job_id,key.lease_generation,key.worker_actor,digest)).fetchone()==(1,))
            return rows[0]
    def capture(self,stage,key,digest,private_store):
        _need(stage not in self.rows and stage in KINDS and all(r in self.rows for r in tuple(KINDS)[:tuple(KINDS).index(stage)]))
        review_id,test_id=self._receipt(stage,key,digest)
        raw,_=_read(private_store,key,digest)
        _need(self.store.put(key,digest,raw))
        retained,identity=_read(self.store,key,digest);_need(retained==raw)
        _need(self._receipt(stage,key,digest)==(review_id,test_id))
        self.rows[stage]=Receipt(key,digest,review_id,test_id,identity)
    @contextmanager
    def source_fds_for_planned_GM(self):
        """Trusted fixture custody only; caller still needs GM canonical approvals."""
        _guard();_need(tuple(self.rows)==tuple(KINDS))
        with self.admin() as c:
            _admin(c)
            _need(c.execute("""SELECT q.state,q.generation FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
             WHERE (m.tenant_id,m.subject,m.request_key,m.stage,m.job_key)=(%s,%s,%s,'GM',%s)""",(self.tenant,self.subject,self.request,self.request)).fetchone()==("PLANNED",0))
        fds={}
        try:
            for stage,r in self.rows.items():
                _need(self._receipt(stage,r.key,r.digest)==(r.review_id,r.test_id))
                _,identity=_read(self.store,r.key,r.digest);_need(identity==r.identity)
                fd=os.open(self.store._name(r.key,r.digest),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.store._dir)
                fds[KINDS[stage]]=fd
                st=os.fstat(fd);_need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==r.identity)
            yield fds
        finally:
            for fd in fds.values():os.close(fd)
