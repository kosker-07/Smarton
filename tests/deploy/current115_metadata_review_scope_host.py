"""Root-peer witness/approval adapter for separate reviewer-only scratch.

Source-only review. No grants, role creation, action, reviewer decision or
epoch. A root descriptor is externally approved; this file never issues one.
The actual original runtime collector rechecks every context field later.
"""
from hashlib import sha1,sha256
import json,os,re,stat,time
from contextlib import contextmanager
from pathlib import Path
from internal.runtime.current115_metadata_review_scope import native_from_fd
from internal.runtime.current115_metadata_operator_scope_signature import policy_from_fd,signed_scope_from_fds

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_SCOPE_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)
class Hold(RuntimeError):pass
def need(v):
    if v is not True:raise Hold("reviewer-only protected native scope unavailable")

def require_reviewed_scope_adapter():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_SCOPE_PINS))
    for path,digest in REVIEWED_SCOPE_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)

def locked_root_context(c,*,tenant,subject,request_key,job_id,review_opened=False):
    """Actual root peer witness, not a substitute for worker current guard.

    Independent operator can approve only a fresh measured locked witness.
    This query returns exact nonsecret v2 hold/ref/context hashes, not ref or
    plan bytes. Later actual original runtime collector recomputes the same.
    """
    need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
    marker=c.execute("""SELECT scope,system_identifier,plan_sha256 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker
      WHERE system_identifier=(SELECT system_identifier::text FROM pg_control_system())""").fetchall()
    need(len(marker)==1)
    journal=c.execute("""SELECT count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\n' ORDER BY ordinal,event),'UTF8')),'hex')
    FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal""").fetchone()
    need(journal[0]==230)
    rows=c.execute("""SELECT jsonb_build_object(
      'tenant_id',q.tenant_id,'subject',q.subject,'request_key',m.request_key,'job_id',q.request_key,'stage','A01',
      'worker_actor',a.worker_actor,'generation',a.lease_generation,'attempt_id',a.attempt_id,'attempt_state',a.state,
      'manifest_sha',encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),
      'launch_sha',encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),
      'plan_sha',l.plan_sha,'source_sha',l.source_sha,'request_sha',l.request_sha,'payload_sha',l.payload_sha,'configuration_sha',l.configuration_sha,
      'owner_actor',m.owner_actor,'operator_actor',m.operator_actor,'launch_reviewer_actor',l.reviewer_actor,'configuration_reviewer_actor',cb.reviewer_actor,
      'reservation_id',a.reservation_id,'reservation_generation',g.reservation_generation,
      'hold_commitment_sha',encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-hold-v2',q.tenant_id::text,q.subject::text,q.request_key::text,a.lease_generation,
      l.plan_sha,l.source_sha,l.request_sha,h.reservation_id,h.amount,h.period_start::text,h.authority_sha,h.job_sha,h.config_sha,h.grant_expiry,h.reservation_expiry,h.lease_until,
      rv.kind,rv.amount,rv.currency,rv.period_start::text,ob.state,g.reservation_generation,g.reserved_microusd)::text,'UTF8')),'hex'),
      'credential_ref_commitment_sha',encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-ref-v2',l.provider,l.credential_ref,l.credential_generation,l.configuration_sha,l.plan_sha,l.source_sha,l.request_sha)::text,'UTF8')),'hex'),
      'credential_generation',l.credential_generation,'owner_review_until',floor(extract(epoch FROM m.expires_at))::bigint,
      'launch_review_until',floor(extract(epoch FROM l.expires_at))::bigint,'lease_until',g.lease_until,'hold_until',h.reservation_expiry,
      'native_request_sha',encode(sha256(convert_to(n.request_key,'UTF8')),'hex'),'broker_binding_present',false,'actual_broker_epoch',NULL::bigint,
      'launch_observed',true,'budget_state',ob.state,'fixture_only',true,'held_amount_minor',h.amount,'reserved_microusd',g.reserved_microusd,
      'hold_commitment_version','smarton-a01-metadata-hold-v2','reference_commitment_version','smarton-a01-metadata-ref-v2')
      FROM snapshot_v1.customer_strategy_manifest m
      JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.customer_strategy_request n USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
      JOIN snapshot_v1.customer_strategy_manifest_a01_prepared prepared ON (prepared.tenant_id,prepared.subject,prepared.request_key,prepared.job_id)=(x.tenant_id,x.subject,x.request_key,x.job_key)
      JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
      JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
      JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
      JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
      JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.job_id,l.request_key)=(x.tenant_id,x.subject,x.job_key,x.request_key)
      JOIN snapshot_v1.manifest_launch_observed observed ON (observed.tenant_id,observed.subject,observed.job_id,observed.attempt_id)=(a.tenant_id,a.subject,a.job_id,a.attempt_id)
      JOIN snapshot_v1.a01_hold_approval h ON (h.tenant_id,h.subject,h.job_id,h.generation,h.worker_actor,h.reservation_id)=(a.tenant_id,a.subject,a.job_id,a.lease_generation,a.worker_actor,a.reservation_id)
      JOIN snapshot_v1.a01_hold_binding b ON (b.tenant_id,b.subject,b.job_id,b.generation,b.reservation_id)=(h.tenant_id,h.subject,h.job_id,h.generation,h.reservation_id)
      JOIN snapshot_v1.reservation rv ON (rv.tenant_id,rv.request_key)=(h.tenant_id,h.reservation_id)
      JOIN snapshot_v1.outbox ob ON (ob.tenant_id,ob.request_key)=(rv.tenant_id,rv.request_key)
      JOIN snapshot_v1.managed_openai_a01_review_binding cb ON (cb.tenant_id,cb.subject,cb.request_key,cb.job_id)=(m.tenant_id,m.subject,m.request_key,q.request_key)
      WHERE (m.tenant_id,m.subject,m.request_key,q.request_key,x.stage,l.stage)=(%s,%s,%s,%s,'A01','A01')
      AND q.generation=1 AND q.state='RUNNING' AND q.lease_owner=a.worker_actor AND q.lease_until>clock_timestamp()
      AND a.state='PRESEND' AND g.active AND NOT g.fixture_only AND g.kill_switch_clear AND g.inputs_reviewed AND g.reservation_generation=1
      AND g.role='A01' AND g.model='gpt-approved-test' AND p.active AND p.provider='openai' AND p.model=g.model
      AND (g.worker_actor,g.reservation_id,g.lease_until)=(a.worker_actor,a.reservation_id,floor(extract(epoch FROM q.lease_until))::bigint)
      AND least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
      AND m.expires_at>clock_timestamp() AND l.expires_at>clock_timestamp() AND p.expires_at>clock_timestamp()
      AND m.operator_actor=u.operator AND cb.stage='A01' AND cb.configuration_sha=l.configuration_sha
      AND prepared.execution_plan_sha=l.plan_sha AND encode(sha256(convert_to(prepared.execution_plan::text,'UTF8')),'hex')=l.plan_sha
      AND (m.envelope->'A01'->>'execution_plan_sha',m.envelope->'A01'->>'source_version_sha',m.envelope->'A01'->>'config_sha',m.envelope->'A01'->>'credential_ref',(m.envelope->'A01'->>'credential_generation')::bigint)=(l.plan_sha,l.source_sha,l.configuration_sha,l.credential_ref,l.credential_generation)
      AND (p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref)=(l.request_sha,l.payload_sha,l.configuration_sha,l.credential_ref)
      AND (observed.request_sha,observed.payload_sha,a.request_sha256)=(l.request_sha,l.payload_sha,l.request_sha)
      AND (h.authority_sha,h.job_sha,h.config_sha,h.credential_ref,h.amount*10000,h.grant_expiry,h.reservation_expiry,h.lease_until)
        =(g.authority_sha256,g.role_job_sha256,l.configuration_sha,l.credential_ref,g.reserved_microusd,g.grant_expires_at,g.reservation_expires_at,g.lease_until)
      AND (rv.kind,rv.currency,rv.period_start,rv.amount,ob.state)=('operating','USD',h.period_start,h.amount,'HELD')
      AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))
      AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked z WHERE (z.tenant_id,z.subject,z.job_id)=(l.tenant_id,l.subject,l.job_id))
      FOR SHARE OF m,u,n,prepared,q,a,g,p,l,observed,h,b,rv,ob,cb""",(tenant,subject,request_key,job_id)).fetchall()
    need(len(rows)==1 and type(rows[0][0]) is dict)
    v=rows[0][0];v.update(profile_scope=marker[0][0],profile_cluster_identifier=marker[0][1],profile_plan_sha=marker[0][2],profile_journal_sha=journal[1])
    need(c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
      (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),
      (SELECT count(*) FROM current115_metadata_owner_v1.owner_decision),
      (SELECT count(*) FROM current115_metadata_admission_v1.review_challenge),
      (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
      (SELECT count(*) FROM current115_metadata_admission_v1.enrollment)""").fetchone()==((0,0,0,1,1,0,0) if review_opened else (0,0,0,0,0,0,0)))
    need(v["held_amount_minor"]*10000==v["reserved_microusd"] and v["budget_state"]=="HELD" and v["actual_broker_epoch"] is None)
    return v

def inspect_scratch(panel,*,native_fd,native,source_container_id,source_archive_path):
    """Exact physical clone identity/containment from actual root host."""
    path=panel.native_approval_path;a=path.lstat();b=os.fstat(native_fd)
    need(stat.S_ISREG(a.st_mode) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and panel.native_approval_sha==native.digest)
    target=json.loads(panel.cmd("docker","inspect",panel.container))[0]
    source=json.loads(panel.cmd("docker","inspect",source_container_id))[0]
    need(target["State"]["Running"] is True and source["State"]["Running"] is False and target["Id"]!=source["Id"])
    need(not target["HostConfig"]["PortBindings"] and len(target["NetworkSettings"]["Networks"])==1 and target["Config"]["Labels"].get("smarton.scratch.native-a01-metadata-review") is not None)
    netname=next(iter(target["NetworkSettings"]["Networks"]))
    net=json.loads(panel.cmd("docker","network","inspect",netname))[0]
    need(net["Internal"] is True and net["IPAM"]["Config"][0]["Subnet"]==str(native.cidr))
    ip=target["NetworkSettings"]["Networks"][netname]["IPAddress"];need(ip==panel.ip)
    def volume(d):
        rows=[m for m in d["Mounts"] if m["Type"]=="volume" and m["Destination"]=="/var/lib/postgresql/data"]
        need(len(rows)==1);return rows[0]["Name"]
    target_volume=volume(target);source_volume=volume(source);need(target_volume!=source_volume)
    need(sum(1 for m in target["Mounts"] if m["Type"]=="bind" and m["Source"]==str(path.parent) and m["RW"] is False)==1)
    fd=os.open(source_archive_path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_uid==0 and stat.S_IMODE(before.st_mode)&0o077==0)
        h=sha256()
        while True:
            b=os.read(fd,1048576)
            if not b:break
            h.update(b)
        after=os.fstat(fd);need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns))
    finally:os.close(fd)
    return dict(container_id=target["Id"],image_id=target["Image"],volume_name=target_volume,network_id=net["Id"],private_ip=ip,private_cidr=str(native.cidr),
        source_container_id=source["Id"],source_image_id=source["Image"],source_volume_name=source_volume,source_archive_sha=h.hexdigest(),source_stopped=True,approval_mount_sha=native.digest)

def register_review_scope(panel,*,native_fd,expected_native_sha,scope_fd,expected_scope_sha,signature_fd,public_fd,expected_public_sha,
                         operator_policy_fd,expected_operator_policy_sha,tenant,subject,request_key,job_id,source_container_id,source_archive_path):
    """Only after independent exact source and dynamic root approval."""
    require_reviewed_scope_adapter()
    native=native_from_fd(native_fd,expected_sha=expected_native_sha,expected_request_sha=sha256(request_key.encode("ascii")).hexdigest(),now=int(time.time()))
    policy=policy_from_fd(operator_policy_fd,expected_sha=expected_operator_policy_sha,expected_public_sha=expected_public_sha,native=native,now=int(time.time()))
    p=json.loads(policy.canonical_record)
    need((tenant,subject,request_key,job_id)==(p["tenant_id"],p["subject"],p["request_key"],p["job_id"]))
    scratch=inspect_scratch(panel,native_fd=native_fd,native=native,source_container_id=source_container_id,source_archive_path=source_archive_path)
    with panel.admin_connect("smarton") as c:
        context=locked_root_context(c,tenant=tenant,subject=subject,request_key=request_key,job_id=job_id)
        candidate=signed_scope_from_fds(scope_fd,signature_fd,public_fd,expected_public_sha=expected_public_sha,
            expected_sha=expected_scope_sha,native=native,observed_context=context,observed_scratch=scratch,
            expected_policy_sha=p["identity_policy_sha"],expected_nonce_sha=p["nonce_sha"],expected_root_actor=p["root_operator_actor"],now=int(time.time()))
        doc=json.loads(candidate.canonical_record);v=json.loads(doc["intent_text"])["intent"]
        need(doc["scratch_sha"]==p["scratch_sha"] and int(time.time())<doc["operator_approval_until"]<=p["operator_max_until"]
            and doc["operator_approval_until"]-int(time.time())<=p["review_window_seconds"])
        for field in ("tenant_id","subject","request_key","job_id","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor"):
            need(v[field]==p[field])
        with panel.connect("snapshot_owner") as owner:
            need(owner.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
            need(owner.execute("SELECT current115_metadata_review_scope_v1.register_approved_scope(%s,%s)",
                (candidate.canonical_record.decode("ascii"),candidate.digest)).fetchone()==(True,))
            owner.commit()
    return candidate

def verify_registered_review_witness(panel,*,candidate,runtime,authority,expected_native_policy_sha,witness):
    """Trusted actual scope verifier for the dedicated reviewer application.

    No caller/HTTP witness shapes accepted as authority. The actual registered
    scope, still-current original guarded runtime context, immutable owner
    decision and operator challenge are independently checked here.
    """
    try:
        require_reviewed_scope_adapter()
        from internal.runtime.current115_metadata_review_scope import ReviewScopeCandidate
        from internal.runtime.current115_metadata_application_repository import MetadataAllocationRepository,MetadataCurrentContext,review_intent_from_context
        from internal.runtime.current115_metadata_reviewer_fixture_http import CurrentReviewWitness
        from internal.skills.role_execution import Authority
        need(type(candidate) is ReviewScopeCandidate and type(runtime) is MetadataAllocationRepository and type(authority) is Authority
            and type(witness) is CurrentReviewWitness)
        doc=json.loads(candidate.canonical_record);v=json.loads(doc["intent_text"])["intent"]
        t,s,k,j=(v[x] for x in ("tenant_id","subject","request_key","job_id"))
        need((witness.root_scope_sha,witness.intent_sha,witness.identity_policy_sha,witness.nonce_sha,witness.reviewer_actor)==
            (candidate.digest,doc["intent_sha"],doc["identity_policy_sha"],doc["nonce_sha"],v["proposed_metadata_reviewer_actor"]))
        need(expected_native_policy_sha==doc["identity_policy_sha"])
        need((authority.key.tenant,authority.key.subject,authority.key.job_id,authority.key.worker_actor,authority.key.lease_generation)==
            (t,s,j,v["worker_actor"],v["generation"]) and authority.lease_until==v["lease_until"] and time.time()<authority.lease_until)
        with panel.admin_connect("smarton") as c:
            context=locked_root_context(c,tenant=t,subject=s,request_key=k,job_id=j,review_opened=True)
            from internal.runtime.current115_metadata_review_scope import PROPOSED
            need(set(context)==set(v)-PROPOSED and all(type(context[x]) is type(v[x]) and context[x]==v[x] for x in context))
            row=c.execute("""SELECT b.approval_sha,b.intent_sha,b.identity_policy_sha,b.nonce_sha,b.operator_approval_until,
              o.intent_sha,o.owner_actor,o.operator_actor,ch.intent_sha,ch.nonce_sha,ch.identity_policy_sha,
              floor(extract(epoch FROM ch.expires_at))::bigint
              FROM current115_metadata_review_scope_v1.approved_scope b
              JOIN current115_metadata_owner_v1.owner_decision o ON (o.tenant_id,o.subject,o.request_key,o.intent_sha)=(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent_sha)
              JOIN current115_metadata_admission_v1.review_challenge ch ON (ch.tenant_id,ch.subject,ch.request_key,ch.intent_sha)=(o.tenant_id,o.subject,o.request_key,o.intent_sha)
              WHERE b.approval_sha=%s AND b.operator_approval_until>extract(epoch FROM clock_timestamp())
              AND o.expires_at>clock_timestamp() AND ch.expires_at>clock_timestamp()
              AND NOT EXISTS(SELECT FROM current115_metadata_review_scope_v1.revoked)
              AND NOT EXISTS(SELECT FROM current115_metadata_owner_v1.revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(o.tenant_id,o.subject,o.request_key))
              AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(ch.tenant_id,ch.subject,ch.request_key))
              FOR SHARE OF b,o,ch""",(candidate.digest,)).fetchall()
            need(row==[(candidate.digest,doc["intent_sha"],doc["identity_policy_sha"],doc["nonce_sha"],doc["operator_approval_until"],
                doc["intent_sha"],v["owner_actor"],v["operator_actor"],doc["intent_sha"],doc["nonce_sha"],doc["identity_policy_sha"],witness.expires_at)])
            current=runtime.collect_context(authority=authority,native_request=k,request_sha=v["request_sha"])
            need(type(current) is MetadataCurrentContext)
            intent=review_intent_from_context(current,proposed_reviewer=v["proposed_metadata_reviewer_actor"],proposed_broker=v["proposed_broker_actor"],
                native_approval_sha=v["native_approval_sha"],native_approval_purpose=v["native_approval_purpose"],native_approval_until=v["native_approval_until"],
                scratch_sha=v["scratch_identity_commitment_sha"],requested_until=v["requested_review_until"],now=int(time.time()))
            need(intent.commitment_sha256==doc["intent_sha"] and intent.canonical_record.decode("ascii")==doc["intent_text"])
        return True
    except Exception:return False

def registered_review_witness(panel,*,candidate,runtime,authority,expected_native_policy_sha):
    """Root-only verified bind projection; child gets no root peer/IPC SQL."""
    require_reviewed_scope_adapter()
    from internal.runtime.current115_metadata_review_scope import ReviewScopeCandidate
    from internal.runtime.current115_metadata_reviewer_fixture_http import CurrentReviewWitness
    need(type(candidate) is ReviewScopeCandidate)
    doc=json.loads(candidate.canonical_record);v=json.loads(doc["intent_text"])["intent"]
    rows=panel.admin("""SELECT floor(extract(epoch FROM expires_at))::bigint FROM current115_metadata_admission_v1.review_challenge
      WHERE (tenant_id,subject,request_key,intent_sha,nonce_sha,identity_policy_sha)=(%s,%s,%s,%s,%s,%s)""",
      (v["tenant_id"],v["subject"],v["request_key"],doc["intent_sha"],doc["nonce_sha"],doc["identity_policy_sha"]))
    need(len(rows)==1 and len(rows[0])==1)
    witness=CurrentReviewWitness(candidate.digest,doc["intent_sha"],doc["identity_policy_sha"],doc["nonce_sha"],v["proposed_metadata_reviewer_actor"],rows[0][0])
    need(verify_registered_review_witness(panel,candidate=candidate,runtime=runtime,authority=authority,expected_native_policy_sha=expected_native_policy_sha,witness=witness))
    return witness

def write_registered_witness(path,witness):
    """One-shot protected root handoff, no raw server nonce or authority grant.

    Child service independently reads exact approved challenge under its own
    dedicated mTLS role on GET/POST/step-up; no generic root IPC.
    """
    require_reviewed_scope_adapter()
    from internal.runtime.current115_metadata_reviewer_fixture_http import CurrentReviewWitness
    need(type(witness) is CurrentReviewWitness)
    path=Path(path);need(path.is_absolute() and path.name=="registered-review-bind.json" and not path.parent.is_symlink())
    parent=path.parent.lstat();need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and stat.S_IMODE(parent.st_mode)==0o700)
    body=(json.dumps(dict(purpose="SMARTON_CURRENT115_METADATA_REVIEWER_BIND_V1",root_scope_sha=witness.root_scope_sha,
        intent_sha=witness.intent_sha,identity_policy_sha=witness.identity_policy_sha,nonce_sha=witness.nonce_sha,
        reviewer_actor=witness.reviewer_actor,expires_at=witness.expires_at),sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        need(os.write(fd,body)==len(body));os.fsync(fd)
    finally:os.close(fd)
    return sha256(body).hexdigest()

# Exact NEW functions only. No enroll, no scope-schema or historical grant.
REVIEW_ONLY_GRANTS={
 "customer_strategy_limit_admin":("current115_metadata_owner_v1","current115_metadata_admission_v1",
    ("current115_metadata_owner_v1.record_owner_decision(text,text,text,text,text,text,text,text,text,timestamptz)",
     "current115_metadata_owner_v1.revoke_owner_decision(text,text)",
     "current115_metadata_admission_v1.revoke_metadata(text,text)")),
 "customer_strategy_starter":("current115_metadata_admission_v1",
    ("current115_metadata_admission_v1.open_review(text,text,text,text,text,text,timestamptz)",)),
 "role_attempt_runtime":("current115_metadata_admission_v1",
    ("current115_metadata_admission_v1.collect_current_context(text,text,text,text,text,bigint,text)",)),
 "customer_strategy_metadata_review_service":("current115_metadata_admission_v1","current115_metadata_ui_v1",
    ("current115_metadata_admission_v1.read_review_challenge(text)",
     "current115_metadata_admission_v1.approve_verified_review(text,text,text,text,text,text,bigint,text,timestamptz)",
     "current115_metadata_ui_v1.open_state(text,text,text,text,text,bigint)",
     "current115_metadata_ui_v1.lookup_state(text)",
     "current115_metadata_ui_v1.consume_action(text,text,text,text,text,bigint)",
     "current115_metadata_ui_v1.load_action(text,text,text)")),
}
NEW_SCHEMAS=("current115_metadata_owner_v1","current115_metadata_admission_v1","current115_metadata_ui_v1","current115_metadata_review_scope_v1")
def _old_catalog(panel):
    # Exact old function and role ACL inventory, no credential hashes.
    return panel.admin("""SELECT encode(sha256(convert_to(jsonb_build_object(
      'functions',(SELECT jsonb_agg(jsonb_build_array(p.oid,p.prosrc,p.proowner,p.proacl,p.proconfig,p.prosecdef,p.provolatile) ORDER BY p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
      'tables',(SELECT jsonb_agg(jsonb_build_array(c.oid,c.relowner,c.relacl,c.relrowsecurity,c.relforcerowsecurity) ORDER BY c.oid) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
      'policies',(SELECT jsonb_agg(jsonb_build_array(p.oid,p.polrelid,p.polcmd,p.polroles,p.polpermissive,p.polqual::text,p.polwithcheck::text) ORDER BY p.oid) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
      'roles',(SELECT jsonb_agg(jsonb_build_array(a.oid,a.rolname,a.rolcanlogin,a.rolpassword IS NULL,a.rolsuper,a.rolbypassrls,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolreplication,has_database_privilege(a.oid,'smarton','CONNECT'),r.rolconfig) ORDER BY a.oid) FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid),
      'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.roleid,m.member,m.grantor) FROM pg_auth_members m))::text,'UTF8')),'hex')""")[0][0]
def _new_acl(panel,active):
    for role,spec in REVIEW_ONLY_GRANTS.items():
        schemas=spec[:-1];allowed=spec[-1]
        actual=panel.admin("""SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
          WHERE n.nspname=ANY(%s) AND has_function_privilege(%s,p.oid,'EXECUTE') ORDER BY 1""",(list(NEW_SCHEMAS),role))
        # Resolve regprocedure spelling through actual PG (timestamptz aliases).
        expected=panel.admin("SELECT to_regprocedure(x)::text FROM unnest(%s::text[]) x ORDER BY 1",(list(allowed),)) if active else []
        need(actual==expected)
        actual_schemas=panel.admin("SELECT nspname FROM pg_namespace WHERE nspname=ANY(%s) AND has_schema_privilege(%s,oid,'USAGE') ORDER BY 1",(list(NEW_SCHEMAS),role))
        need(actual_schemas==[(x,) for x in sorted(schemas)] if active else actual_schemas==[])
        need(panel.admin("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname=ANY(%s) AND c.relkind IN ('r','p','v','m','f')
          AND (has_any_column_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,c.oid,'DELETE,TRUNCATE,TRIGGER'))""",
          (list(NEW_SCHEMAS),role,role))==[(0,)])
    need(panel.admin("""SELECT NOT has_function_privilege('role_attempt_runtime','current115_metadata_admission_v1.enroll(text,text,text,text,text,bigint,text)','EXECUTE'),
      NOT has_function_privilege('role_attempt_runtime','snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','EXECUTE')""")==[(True,True)])
    need(panel.admin("""SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE (n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%')
      AND has_function_privilege('customer_strategy_metadata_review_service',p.oid,'EXECUTE')""")==[(0,)])

@contextmanager
def temporary_review_only_acl(panel,*,candidate,check):
    """Only after independent root/identity/source activation approval.
    No scope schema grant, new enrollment, general table or old callback ACL.
    Release fixture independently owns new synthetic role provisioning and
    final service/realm/volume cleanup. This retires exact new grants.
    """
    require_reviewed_scope_adapter()
    from internal.runtime.current115_metadata_review_scope import ReviewScopeCandidate
    need(type(candidate) is ReviewScopeCandidate and candidate.enrollment_authorized is False and candidate.transport_authorized is False)
    doc=json.loads(candidate.canonical_record)
    need(panel.admin("""SELECT approval_sha,intent_sha,identity_policy_sha,nonce_sha
      FROM current115_metadata_review_scope_v1.approved_scope
      WHERE slot AND operator_approval_until>extract(epoch FROM clock_timestamp())
      AND NOT EXISTS(SELECT FROM current115_metadata_review_scope_v1.revoked)""")==[(candidate.digest,doc["intent_sha"],doc["identity_policy_sha"],doc["nonce_sha"])])
    need(panel.admin("""SELECT count(*) FROM pg_roles r WHERE r.rolname='customer_strategy_metadata_review_service' AND r.rolcanlogin
      AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolinherit OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
      AND NOT EXISTS(SELECT FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid)""")==[(1,)])
    _new_acl(panel,False);before=_old_catalog(panel)
    granted=False
    try:
        with panel.admin_connect("smarton") as c:
            for role,spec in REVIEW_ONLY_GRANTS.items():
                c.execute("GRANT USAGE ON SCHEMA "+",".join(spec[:-1])+" TO "+role)
                c.execute("GRANT EXECUTE ON FUNCTION "+",".join(spec[-1])+" TO "+role)
        granted=True
        _new_acl(panel,True);need(_old_catalog(panel)==before)
        check("metadata_actual_new_review_only_acl_exact_no_old_change",True)
        yield
    finally:
        try:
            # Close root-approved admission before retiring new process ACLs.
            with panel.connect("snapshot_owner") as c:
                need(c.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
                need(c.execute("SELECT current115_metadata_review_scope_v1.revoke_approved_scope(%s)",(candidate.digest,)).fetchone() in ((True,),(False,)))
            need(panel.admin("SELECT count(*) FROM current115_metadata_review_scope_v1.revoked")==[(1,)])
            check("metadata_actual_root_scope_retired",True)
        finally:
            if granted:
                with panel.admin_connect("smarton") as c:
                    for role,spec in REVIEW_ONLY_GRANTS.items():
                        c.execute("REVOKE EXECUTE ON FUNCTION "+",".join(spec[-1])+" FROM "+role)
                        c.execute("REVOKE USAGE ON SCHEMA "+",".join(spec[:-1])+" FROM "+role)
                _new_acl(panel,False);need(_old_catalog(panel)==before)
                check("metadata_actual_new_review_only_acl_retired",True)
