"""Read-only native corrected115 A01 continuation contract and private custody hook.

Source candidate ONLY. No callback grants, provider call, launch, new role,
worker activation, or historical repair. Positive execution remains HOLD until
the separate scoped corrected115 wrapper/adapter and independent root approval
are accepted. A fresh prospective signed request is required.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
import ipaddress,os,re,stat,time
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import Authority,ExecutionKey
from internal.skills.openai_transport import _payload

ROOT=Path(__file__).resolve().parents[2]
PURPOSE="SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1"
SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
STAGES=("A01","A02","A13","A14","GM")
POS="tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py"
POS_BLOB="5160d13408d7d38c5e001c46c3cc44645ef7e00a"
ACCEPT="tests/postgres/signed_a01_independent_acceptance_case.py"
ACCEPT_BLOB="f7ec58855c824e651b6cddbd7f7d10c2e35efaeb"
HANDOFF="tests/deploy/current115_native_four_stage_handoff.py"
HANDOFF_BLOB="1ce6723e9f9cbd66fb11eedca301183ae9e0a230"
# Must be populated only after independent current115 scoped wrapper and
# protected broker/reviewer adapter review. Empty by design; no "test bypass".
REVIEWED_PROFILE_PINS=()
class Hold(RuntimeError):pass
def need(v):
    if not v:raise Hold("native current115 A01 continuation unavailable")
def sha(v):return sha256(v).hexdigest()
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def key48(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{48}",v) is not None
def exact(path,blob):
    raw=(ROOT/path).read_bytes()
    need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob)
    return raw.decode()
def swap(code,a,b):
    need(code.count(a)==1)
    return code.replace(a,b,1)
def disposable():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_ONLY")=="yes")
def require_reviewed_profile():
    """No callback role grants or activation while independent review is HOLD."""
    disposable()
    need(bool(REVIEWED_PROFILE_PINS))
    for path,digest in REVIEWED_PROFILE_PINS:exact(path,digest)

@dataclass(frozen=True,slots=True,repr=False)
class ActivationDescriptor:
    scope:str
    system_identifier:str
    journal_sha:str
    plan_sha:str
    private_cidr:str
    native_request_sha:str
    operator_until:int
    purpose:str
    digest:str
    @classmethod
    def from_bytes(cls,raw,*,expected_digest,clock=time.time):
        need(type(raw) is bytes and 0<len(raw)<=4096 and hex64(expected_digest) and sha(raw)==expected_digest)
        try:scope,system,journal,plan,cidr,request,expiry,purpose=raw.decode("ascii").splitlines()
        except (ValueError,UnicodeError):raise Hold("native activation scope unavailable") from None
        need(raw==("\n".join((scope,system,journal,plan,cidr,request,expiry,purpose))+"\n").encode("ascii") and purpose==PURPOSE and scope==SCOPE and re.fullmatch(r"[0-9]{19,20}",system) is not None)
        need(all(hex64(x) for x in (journal,plan,request)) and re.fullmatch(r"[0-9]{10}",expiry) is not None)
        try:network=ipaddress.IPv4Network(cidr,strict=True)
        except ValueError:raise Hold("native activation private network unavailable") from None
        allowed=(ipaddress.IPv4Network("10.0.0.0/8"),ipaddress.IPv4Network("172.16.0.0/12"),ipaddress.IPv4Network("192.168.0.0/16"))
        need(str(network)==cidr and 16<=network.prefixlen<=30 and any(network.subnet_of(n) for n in allowed))
        until=int(expiry);need(clock()<until<=clock()+1800)
        return cls(scope,system,journal,plan,cidr,request,until,purpose,expected_digest)
    @classmethod
    def from_protected_file(cls,path,*,expected_digest,clock=time.time):
        disposable()
        path=Path(path);need(path.is_absolute() and path.name=="approval.txt")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            a=os.fstat(fd)
            ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=4096)
            raw=os.pread(fd,4097,0);need(len(raw)==a.st_size and ident(a)==ident(os.fstat(fd)))
        finally:os.close(fd)
        return cls.from_bytes(raw,expected_digest=expected_digest,clock=clock)

@dataclass(frozen=True,slots=True,repr=False)
class ClaimContext:
    descriptor:ActivationDescriptor
    tenant:str
    subject:str
    native_key:str
    manifest_sha:str
    operator_actor:str
    owner_actor:str
    job_id:str
    worker_actor:str
    generation:int
    lease_until:int
    attempt_id:str
    request_sha:str
    payload_sha:str
    configuration_sha:str
    profile_versions:tuple

def checked_context(*,panel,native_key,envelope,state,repo,attempt,descriptor):
    """Read-only actual prospective native claim. No launch or role grants."""
    disposable();require_reviewed_profile()
    need(type(descriptor) is ActivationDescriptor and key48(native_key) and sha(native_key.encode())==descriptor.native_request_sha)
    a=state["authority"];r=state["request"];execution=state["execution"]
    need(type(a) is Authority and type(a.key) is ExecutionKey and (a.key.tenant,a.key.subject)==(panel.tenant,panel.subject))
    k=a.key;t,s,j=k.tenant,k.subject,k.job_id
    need(j==sha(("customer-strategy-stage-1|"+native_key+"|A01").encode())[:48] and k.lease_generation==1)
    need(a.role=="A01" and a.provider=="openai" and a.model=="gpt-approved-test" and a.route=="gpt-primary" and a.policy_version=="role-artifact-v2")
    need(type(envelope) is dict and envelope==state["prospective_manifest"] and set(envelope)==set(STAGES))
    need(r.request_sha256==execution["provider"]["request_sha256"] and sha(_payload(r))==execution["provider"]["payload_sha256"])
    need(repo.current(k)==a and time.time()+8<a.lease_until<=descriptor.operator_until)
    need(type(state.get("profiles")) is dict and set(state["profiles"])=={"brand","goal"})
    versions=tuple((kind,*state["profiles"][kind]) for kind in sorted(state["profiles"]))
    with panel.admin_connect("smarton") as c:
        need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
        marker=c.execute("SELECT scope,system_identifier,plan_sha256 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker").fetchall()
        need(marker==[(descriptor.scope,descriptor.system_identifier,descriptor.plan_sha)])
        need(c.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()==(descriptor.system_identifier,))
        journal=c.execute("""SELECT count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal""").fetchone()
        # Existing immutable installer digest formula (SQL E'\\n' literal)
        # is independently bound to root's exact accepted activation descriptor.
        need(journal==(230,descriptor.journal_sha))
        rows=c.execute("""SELECT m.envelope,encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),m.operator_actor,m.owner_actor
          FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
          WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) AND encode(sha256(convert_to(r.request_key,'UTF8')),'hex')=%s
          AND m.expires_at>clock_timestamp() AND m.operator_actor=u.operator AND m.owner_actor<>m.operator_actor AND m.owner_actor<>r.subject AND m.operator_actor<>r.subject
          AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(r.tenant_id,r.subject,r.request_key))""",(t,s,native_key,descriptor.native_request_sha)).fetchall()
        need(len(rows)==1 and rows[0][0]==envelope and hex64(rows[0][1]));_,manifest_sha,operator_actor,owner_actor=rows[0]
        need(c.execute("SELECT kind,version,payload_sha256 FROM profile_v1.profile WHERE tenant_id=%s ORDER BY kind",(t,)).fetchall()==list(versions))
        stages=c.execute("""SELECT x.stage,q.state,q.generation FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
          WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage""",(t,s,native_key)).fetchall()
        need(stages==[("A01","RUNNING",1),("A02","PLANNED",0),("A13","PLANNED",0),("A14","PLANNED",0),("GM","PLANNED",0)])
        for stage in STAGES[1:]:
            marker=c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,%s::text)::text,'UTF8')),'hex')",(t,s,native_key,stage)).fetchone()[0]
            need(envelope[stage]["source_version_sha"]==marker and not envelope[stage]["credential_ref"].startswith("ref-unbound"))
        claim=c.execute("""SELECT q.state,q.generation,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint,a.state,a.request_sha256,a.attempt_id
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.role_attempt a ON (q.tenant_id,q.subject,q.request_key,q.generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
          WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(t,s,j)).fetchall()
        need(claim==[("RUNNING",1,k.worker_actor,a.lease_until,"CLAIMED",r.request_sha256,attempt.attempt_id)])
        g=c.execute("""SELECT g.authority_sha256,g.role_job_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref FROM snapshot_v1.role_attempt_grant g
          JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation)
          WHERE (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(%s,%s,%s,1)""",(t,s,j)).fetchall()
        need(g==[(_digest(a),_digest(a.role_job),r.request_sha256,execution["provider"]["payload_sha256"],envelope["A01"]["config_sha"],envelope["A01"]["credential_ref"])])
        need(c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)""").fetchone()==(0,0,0,0))
    return ClaimContext(descriptor,t,s,native_key,manifest_sha,operator_actor,owner_actor,j,k.worker_actor,1,a.lease_until,attempt.attempt_id,r.request_sha256,execution["provider"]["payload_sha256"],envelope["A01"]["config_sha"],versions)

def read_current_launch(*,panel,context):
    """Candidate binding metadata after independently approved canonical launch.
    No wrapper insertion, grant, operator admission or authority creation.
    """
    disposable();require_reviewed_profile();need(type(context) is ClaimContext)
    x=context
    with panel.admin_connect("smarton") as c:
        need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
        rows=c.execute("""SELECT encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),floor(extract(epoch FROM a.expires_at))::bigint,a.request_key,a.stage,a.request_sha,a.payload_sha,a.configuration_sha
          FROM snapshot_v1.manifest_launch_approval a WHERE (a.tenant_id,a.subject,a.job_id)=(%s,%s,%s) AND a.expires_at>clock_timestamp()
          AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked v WHERE (v.tenant_id,v.subject,v.job_id)=(a.tenant_id,a.subject,a.job_id))""",(x.tenant,x.subject,x.job_id)).fetchall()
    need(len(rows)==1);launch_sha,until,key,stage,request,payload,config=rows[0]
    need(hex64(launch_sha) and (key,stage,request,payload,config)==(x.native_key,"A01",x.request_sha,x.payload_sha,x.configuration_sha) and time.time()<until<=x.lease_until and until<=x.descriptor.operator_until)
    return launch_sha,until

def launch_source_fragment():
    """Verified reviewed fixture block only. Not executed by this module."""
    source=exact(POS,POS_BLOB)
    begin="    # Actual independent launch review of this immutable signed plan."
    end="    from signed_a01_mtls_broker_actual_case import run as wire"
    need(source.count(begin)==source.count(end)==1)
    a,b=source.index(begin),source.index(end);need(a<b)
    fragment=source[a:b]
    need('approve_manifest_launch' in fragment and 'PRESEND' in fragment and 'claim_default_send_fence' in fragment and 'wire(panel' not in fragment)
    return fragment

def acceptance_source_with_custody():
    """Preserve exact reviewed promotion/A15 accept code; capture before close."""
    source=exact(ACCEPT,ACCEPT_BLOB)
    # The current native fixture uses distinct server/client CAs and the
    # exact original queue-reviewer cert via panel.cert_pair; no old endpoint
    # or old shared-CA assumptions are substituted into a live adapter.
    source=swap(source,'(panel.pem/"queue_reviewer.crt").read_bytes()','panel.cert_pair("queue_reviewer")[0].read_bytes()')
    anchor='            check("signed_accept_exact_derived_lineage",panel.admin("SELECT source_artifact_sha256,review_sha256,proof_sha256 FROM snapshot_v1.a01_public_derived"),[(digest,verdict,independent.proof_sha256)])'
    source=swap(source,anchor,anchor+'\n            capture_accepted_A01(key,digest,store)\n')
    return source

def accept_and_capture(*,panel,a,request,repo,plan,attempt,independent_response,connect,reviewer_id,tester_id,check,custody):
    """Conditional actual reviewed receipt/promotion/custody, no fake output.
    The exact shared custody reader independently verifies canonical ACCEPTED
    receipts and actual usage evidence; capture occurs before source store close.
    """
    disposable();require_reviewed_profile()
    exact(HANDOFF,HANDOFF_BLOB)
    from current115_native_four_stage_handoff import AcceptedUpstreamCustody
    need(type(custody) is AcceptedUpstreamCustody and not custody.rows)
    code=acceptance_source_with_custody()
    def capture(key,digest,store):
        custody.capture("A01",key,digest,store)
        need(tuple(custody.rows)==("A01",))
    ns={"__name__":"current115_native_exact_A01_independent_acceptance","__file__":str(ROOT/ACCEPT),"capture_accepted_A01":capture}
    exec(compile(code,ns["__file__"],"exec"),ns)
    ns["run"](panel,a,request,repo,plan,attempt,independent_response,connect,reviewer_id,tester_id,check)
    need(tuple(custody.rows)==("A01",))

CONTINUATION_ROLES=frozenset(("customer_strategy_launch_reviewer","customer_strategy_transport_broker","production_usage_reviewer","a01_promotion_writer","a01_derived_projector","artifact_evidence_writer","artifact_reviewer","artifact_reader","a01_review_source_reader"))
PRIVATE_CALLBACKS=(
 "snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)",
 "snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)",
 "snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)",
)
@dataclass(frozen=True,slots=True,repr=False)
class RetireBaseline:
    roles:tuple
    historical:tuple
    wrapper_acl:tuple

def retirement_baseline(panel):
    """Read-only snapshot before the accepted scoped adapter opens any role.
    The adapter owns all grants/revocations; no mutable SQL in this contract.
    """
    disposable();require_reviewed_profile()
    with panel.admin_connect("smarton") as c:
        need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
        roles=c.execute("""SELECT a.rolname::text,a.rolpassword IS NULL,has_database_privilege(a.oid,'smarton','CONNECT'),a.rolcanlogin,r.rolconfig
          FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid WHERE a.rolname=ANY(%s) ORDER BY a.rolname""",(sorted(CONTINUATION_ROLES),)).fetchall()
        need(len(roles)==len(CONTINUATION_ROLES) and all(x[1:3]==(True,False) for x in roles))
        historical=c.execute("""SELECT p.oid::regprocedure::text,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proacl::text,
          NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE'),NOT has_function_privilege('production_usage_reviewer',p.oid,'EXECUTE')
          FROM pg_proc p WHERE p.oid=ANY(ARRAY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x)) ORDER BY p.oid::regprocedure::text""",(list(PRIVATE_CALLBACKS),)).fetchall()
        need(len(historical)==len(PRIVATE_CALLBACKS) and all(x[3:]==(True,True) for x in historical))
        wrapper=c.execute("""SELECT p.oid::regprocedure::text,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proacl::text
          FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='current115_a01_review_v1' ORDER BY p.oid::regprocedure::text""").fetchall()
        need(bool(wrapper))
    return RetireBaseline(tuple(roles),tuple(historical),tuple(wrapper))
def verify_retired(panel,prior):
    disposable();require_reviewed_profile();need(type(prior) is RetireBaseline)
    # Exact same read-only observation after shared scoped adapter retirement.
    # Any changed historical function/ACL or residual new role fails closed.
    need(retirement_baseline(panel)==prior)

@dataclass(frozen=True,slots=True,repr=False)
class ClaimCapsule:
    """Local references only. Never serialize, log or reuse from another run."""
    authority:object
    request:object
    repo:object
    attempt:object
    policy:object
    contract:object
    content:object
    state:dict
def claim_only_return_source(generated_positive):
    """Exact local fixture splice after existing CLAIM-only terminal checks.
    Future accepted wrapper adapter receives actual live references, never
    reconstructs a claimed job or a public customer projection.
    """
    need(type(generated_positive) is str and "def claim_actual(panel,key,envelope):" in generated_positive)
    need("bridge_claim_exact_no_launch_dispatch_usage" in generated_positive and "bridge_claim_held_zero_settled" in generated_positive)
    need("from signed_a01_mtls_broker_actual_case import run as wire" not in generated_positive and "manifest_launch_approval VALUES" not in generated_positive)
    tail=generated_positive.rstrip()
    need(tail.endswith('[(1,"HELD",1,0)])'))
    code=swap(tail,'    claim_actual(panel,key,envelope)\n','    return claim_actual(panel,key,envelope)\n')
    return code+"\n    return ClaimCapsule(a,request,repo,attempt,policy,contract,content,STATE)\n"
def prepare_actual_capsule(*,panel,native_key,envelope,capsule,descriptor):
    """Conditional same-process live capsule preflight and retire baseline."""
    disposable();require_reviewed_profile();need(type(capsule) is ClaimCapsule)
    ctx=checked_context(panel=panel,native_key=native_key,envelope=envelope,state=capsule.state,repo=capsule.repo,attempt=capsule.attempt,descriptor=descriptor)
    need(capsule.authority==capsule.state["authority"] and capsule.request==capsule.state["request"])
    return ctx,retirement_baseline(panel)
