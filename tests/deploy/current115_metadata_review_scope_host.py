"""Root-peer witness/approval adapter for separate reviewer-only scratch.

Source-only review. No grants, role creation, action, reviewer decision or
epoch. A root descriptor is externally approved; this file never issues one.
The actual original runtime collector rechecks every context field later.
"""
from hashlib import sha1,sha256
import json,os,re,stat,time
from pathlib import Path
from internal.runtime.current115_metadata_review_scope import native_from_fd,scope_from_fd

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_SCOPE_PINS=()
class Hold(RuntimeError):pass
def need(v):
    if v is not True:raise Hold("reviewer-only protected native scope unavailable")

def require_reviewed_scope_adapter():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_SCOPE_PINS))
    for path,digest in REVIEWED_SCOPE_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==digest)

def locked_root_context(c,*,tenant,subject,request_key,job_id):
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
      (SELECT count(*) FROM current115_metadata_admission_v1.enrollment)""").fetchone()==(0,0,0,0,0,0,0))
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

def register_review_scope(panel,*,native_fd,expected_native_sha,scope_fd,expected_scope_sha,tenant,subject,request_key,job_id,
                         expected_policy_sha,expected_nonce_sha,expected_root_actor,source_container_id,source_archive_path):
    """Only after independent exact source and dynamic root approval."""
    require_reviewed_scope_adapter()
    native=native_from_fd(native_fd,expected_sha=expected_native_sha,expected_request_sha=sha256(request_key.encode("ascii")).hexdigest(),now=int(time.time()))
    scratch=inspect_scratch(panel,native_fd=native_fd,native=native,source_container_id=source_container_id,source_archive_path=source_archive_path)
    with panel.admin_connect("smarton") as c:
        context=locked_root_context(c,tenant=tenant,subject=subject,request_key=request_key,job_id=job_id)
        candidate=scope_from_fd(scope_fd,expected_sha=expected_scope_sha,native=native,observed_context=context,observed_scratch=scratch,
            expected_policy_sha=expected_policy_sha,expected_nonce_sha=expected_nonce_sha,expected_root_actor=expected_root_actor,now=int(time.time()))
        with panel.connect("snapshot_owner") as owner:
            need(owner.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()==("snapshot_owner","snapshot_owner",True))
            need(owner.execute("SELECT current115_metadata_review_scope_v1.register_approved_scope(%s,%s)",
                (candidate.canonical_record.decode("ascii"),candidate.digest)).fetchone()==(True,))
            owner.commit()
    return candidate
