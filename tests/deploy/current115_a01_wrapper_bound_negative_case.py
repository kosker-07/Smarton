"""Candidate actual bound negatives for fresh, independent A01 launch-only scratch.

Never invoke from a deployed product. No provider URL, credential, response,
broker bind, launch creation, or old callback grants. Requires separate reviewed
composition, real PRESEND+launch on one disposable native request, and independent
root protected approval for precisely that scope. The caller owns clone cleanup.
"""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
import stat
import threading
import time
from internal.runtime.current115_native_a01_binding_scope import binding_from_root_fd
from internal.runtime.current115_native_a01_endpoint_profile import approval_from_root_fd

SCHEMA="current115_a01_review_v1"
WIRE=SCHEMA+".wire_step(text,text,text,text,text,bigint,bigint,bytea,text,text,text)"
OBSERVE=SCHEMA+".observe(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)"
PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
PROFILE="smarton_openai_a14_corrected_dormant_prospective_boundary"
RUNTIME="role_attempt_runtime"
PINS={
 WIRE:("f0c305e9131e2696487c787f2d4ffe168aefe641c4268b1b601e4caa1921cc6b",True,"v"),
 OBSERVE:("b8e33903e2a6af99ad52c8745df7a9c959d4a68c4e5b33ca36e5bdf2f8fc8837",True,"v"),
 SCHEMA+".confirm(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)":("5740ee14c6c9e85dc88190df3d7c15e171d4e92148f810be6016991c9e677de0",True,"v"),
 SCHEMA+".clear_scope()":("beea1bd38b06d8c67b105b1da5f6caecd228b52ec77ab6be1a96f0c539e3ead3",False,"v"),
 SCHEMA+".immutable()":("5a10bf822c0f4af517b40035e424974bdf5fc6766c6ad0f071c97acd0cf39256",False,"v"),
 SCHEMA+".lock_revocation()":("a1d1752cfd0696fca9911c7c04accf9ffe599b841acaca6fd282a3dcd89bd02d",False,"v"),
 SCHEMA+".profile_current("+SCHEMA+".binding)":("b8fac66c47aadede934c14e295c5c6cbb5dc3e706f6466bc80176e2c0dd1e617",False,"v"),
 SCHEMA+".scope_clean()":("ee87560ee8dd852342625208194d8e7bdc87535c1ec38393e1783e00b98d5dc0",False,"s"),
 SCHEMA+".worker_scope(text,text,text,text,bigint,bigint,text,text,text,boolean)":("46f9e060c2a9a772ae2fd9f181594bd273710b5d53f48ea0af94d3a88c2e9418",False,"v"),
}
def _need(v):
    if v is not True:raise AssertionError("native115 bound negative gate HOLD")
def _one(c,q,args=()):
    row=c.execute(q,args).fetchone();_need(row is not None);return row
def _scope(c,v):
    for guc,key in (("smarton.current115_a01_tenant","tenant_id"),("smarton.current115_a01_subject","subject"),("smarton.current115_a01_job","job_id")):
        c.execute("SELECT set_config(%s,%s,true)",(guc,v[key]))
def _clean(c):
    return _one(c,"SELECT nullif(current_setting('smarton.current115_a01_tenant',true),'') IS NULL AND nullif(current_setting('smarton.current115_a01_subject',true),'') IS NULL AND nullif(current_setting('smarton.current115_a01_job',true),'') IS NULL")==(True,)
def _keys(v):return (v["tenant_id"],v["subject"],v["job_id"])
def _state(c,v):
    return _one(c,"""SELECT
      (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s) AND state='PRESEND'),
      (SELECT count(*) FROM snapshot_v1.production_dispatch),
      (SELECT count(*) FROM snapshot_v1.production_usage_receipt),
      (SELECT count(*) FROM snapshot_v1.manifest_launch_observed),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
      (SELECT count(*) FROM snapshot_v1.manifest_broker_request)""",_keys(v))
def _catalog(c):
    return c.execute("""SELECT p.oid::regprocedure::text,p.prosrc,p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl
     FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace ORDER BY p.oid""").fetchall()
def _pins(c):
    _need(_one(c,"SELECT count(*) FROM pg_proc WHERE pronamespace=%s::regnamespace",(SCHEMA,))==(9,))
    for sig,(digest,definer,volatility) in PINS.items():
        row=_one(c,"""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile,
         p.proconfig,NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
         FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,))
        _need(row[:4]==(digest,"snapshot_owner",definer,volatility) and len(row[4])==1 and row[4][0].replace(" ","")=="search_path=pg_catalog,pg_temp" and row[5] is True)
def _locked_actual(c,v,native):
    """Actual live root-peer rows; locks held until outer scope exits."""
    identity=_one(c,"SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL,system_identifier::text FROM pg_control_system()")
    _need(identity==("smarton","smarton_admin","smarton_admin",True,native.cluster_identifier))
    _need(_one(c,"SELECT scope,system_identifier,plan_sha256 FROM "+PROFILE+".marker")== (v["profile_scope"],native.cluster_identifier,PLAN))
    journal=_one(c,"SELECT count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM "+PROFILE+".journal")
    _need(journal==(230,native.journal_sha256))
    row=_one(c,"""SELECT q.state,q.generation,q.lease_owner,a.state,a.worker_actor,a.request_sha256,
      g.active,g.fixture_only,g.model,g.role,g.kill_switch_clear,g.lease_until,
      m.owner_actor,m.operator_actor,encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),
      l.reviewer_actor,l.request_sha,l.payload_sha,l.configuration_sha,
      encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),
      floor(extract(epoch FROM l.expires_at))::bigint,
      floor(extract(epoch FROM clock_timestamp()))::bigint
      FROM snapshot_v1.queue_job q
      JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id)=(q.tenant_id,q.subject,q.request_key)
      JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
      JOIN snapshot_v1.customer_strategy_run_job x ON (x.tenant_id,x.subject,x.job_key)=(q.tenant_id,q.subject,q.request_key)
      JOIN snapshot_v1.customer_strategy_manifest m ON (m.tenant_id,m.subject,m.request_key)=(x.tenant_id,x.subject,x.request_key)
      JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.job_id,l.request_key)=(x.tenant_id,x.subject,x.job_key,x.request_key)
      JOIN snapshot_v1.customer_strategy_request n ON (n.tenant_id,n.subject,n.request_key)=(m.tenant_id,m.subject,m.request_key)
      JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
      WHERE (q.tenant_id,q.subject,q.request_key,x.request_key,x.stage,l.stage)=(%s,%s,%s,%s,'A01','A01')
      AND a.lease_generation=1 AND q.lease_until>clock_timestamp() AND l.expires_at>clock_timestamp() AND m.expires_at>clock_timestamp()
      AND encode(sha256(convert_to(n.request_key,'UTF8')),'hex')=%s
      AND (p.request_sha256,p.payload_sha256,p.configuration_sha256)=(l.request_sha,l.payload_sha,l.configuration_sha)
      AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked r WHERE (r.tenant_id,r.subject,r.request_key)=(m.tenant_id,m.subject,m.request_key))
      AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked r WHERE (r.tenant_id,r.subject,r.job_id)=(l.tenant_id,l.subject,l.job_id))
      FOR SHARE OF q,a,g,m,l,n,p""",_keys(v)+(v["request_key"],v["native_request_sha"]))
    _need(row[:11]==("RUNNING",1,v["worker_actor"],"PRESEND",v["worker_actor"],v["request_sha"],True,False,"gpt-approved-test","A01",True))
    _need(row[12:20]==tuple(v[k] for k in ("owner_actor","operator_actor","manifest_sha","launch_reviewer_actor","request_sha","payload_sha","configuration_sha","launch_sha")))
    _need(row[21]<v["expires_at"]<=min(row[11],row[20]))
    _need(_state(c,v)==(1,0,0,0,0,0,0))
    _pins(c)
    return row[11],row[20]

@contextmanager
def _actual_runtime_acl(panel):
    # New wrapper-only usage/execute, zero change to original functions.
    with panel.admin_connect("smarton") as c:
        prev=_catalog(c)
        _need(_one(c,"SELECT has_schema_privilege('role_attempt_runtime',%s,'USAGE'),has_function_privilege('role_attempt_runtime',%s,'EXECUTE'),has_function_privilege('role_attempt_runtime',%s,'EXECUTE')",(SCHEMA,WIRE,OBSERVE))==(False,False,False))
        c.execute("GRANT USAGE ON SCHEMA "+SCHEMA+" TO role_attempt_runtime")
        c.execute("GRANT EXECUTE ON FUNCTION "+WIRE+" TO role_attempt_runtime")
        _need(_catalog(c)==prev)
        _need(_one(c,"SELECT count(*) FROM pg_proc WHERE pronamespace=%s::regnamespace AND has_function_privilege(%s,oid,'EXECUTE')",(SCHEMA,RUNTIME))==(1,))
        _need(_one(c,"SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE'),has_function_privilege(%s,%s,'EXECUTE')",
             (RUNTIME,SCHEMA+".binding",RUNTIME,"snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)"))==(False,False))
    try:yield
    finally:
        with panel.admin_connect("smarton") as c:
            c.execute("REVOKE EXECUTE ON FUNCTION "+WIRE+" FROM role_attempt_runtime")
            c.execute("REVOKE USAGE ON SCHEMA "+SCHEMA+" FROM role_attempt_runtime")
            _need(_catalog(c)==prev)
            _need(_one(c,"SELECT has_schema_privilege(%s,%s,'USAGE'),has_function_privilege(%s,%s,'EXECUTE')",(RUNTIME,SCHEMA,RUNTIME,WIRE))==(False,False))

def _enroll(panel,v,approval_sha):
    # Real snapshot_owner peer, only exact new immutable binding, never a
    # canonical predecessor/attempt/dispatch or historical ACL write.
    with panel.connect("snapshot_owner") as c:
        _need(_one(c,"SELECT current_user,session_user,inet_client_addr() IS NULL")==("snapshot_owner","snapshot_owner",True))
        _need(_clean(c));_scope(c,v)
        columns=("tenant_id","subject","request_key","job_id","worker_actor","generation","epoch",
          "request_sha","payload_sha","configuration_sha","launch_sha","profile_scope","cluster_identifier","profile_plan_sha","journal_sha",
          "native_request_sha","manifest_sha","operator_actor")
        c.execute("INSERT INTO "+SCHEMA+".binding("+",".join(columns)+",operator_approval_sha,operator_approval_until,expires_at,fixture_only) VALUES ("+",".join(["%s"]*(len(columns)+1))+",to_timestamp(%s),to_timestamp(%s),true)",tuple(v[k] for k in columns)+(approval_sha,v["operator_approval_until"],v["expires_at"]))
        _need(c.execute("SELECT "+SCHEMA+".profile_current(b) FROM "+SCHEMA+".binding b WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",_keys(v)).fetchone()==(True,))
        c.commit();_need(_clean(c))

def _denied(panel,v,op,overrides=None,preset=False):
    args=dict(op=op,t=v["tenant_id"],s=v["subject"],j=v["job_id"],w=v["worker_actor"],g=1,ep=1,
        challenge=bytes(32),r=v["request_sha"],p=v["payload_sha"],m="gpt-approved-test")
    # Deliberately unrelated challenge; no actual broker binding exists.
    args.update(overrides or {})
    with panel.tls(RUNTIME) as c:
        _need(_one(c,"SELECT current_user,session_user")== (RUNTIME,RUNTIME))
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(v["tenant_id"],v["worker_actor"]))
        scope_names=("smarton.run_tenant","smarton.request_subject","smarton.launch_job","smarton.launch_request","smarton.broker_job")
        before=tuple(_one(c,"SELECT nullif(current_setting(%s,true),'')",(name,))[0] for name in scope_names)
        if preset:c.execute("SELECT set_config('smarton.current115_a01_tenant','wrong',true)")
        _need(_one(c,"SELECT "+SCHEMA+".wire_step("+",".join(["%s"]*11)+")",tuple(args.values()))==(False,))
        _need(_one(c,"SELECT current_setting('smarton.current115_a01_tenant',true)") == ("wrong",) if preset else _clean(c))
        after=tuple(_one(c,"SELECT nullif(current_setting(%s,true),'')",(name,))[0] for name in scope_names)
        _need(before==after)
        c.rollback()

def _revoke_race(panel,v,check):
    """Real PostgreSQL same scoped row lock, rollback then append revocation."""
    panel.switch("snapshot_owner")
    try:
        with panel.local("snapshot_owner") as first,panel.local("snapshot_owner") as second:
            _need(_clean(first) and _clean(second))
            # A rolled-back revocation cannot leave an approval or GUC residue.
            _scope(first,v)
            first.execute("INSERT INTO "+SCHEMA+".revoked(tenant_id,subject,job_id) VALUES (%s,%s,%s)",_keys(v))
            first.rollback()
            _need(_clean(first));_scope(first,v)
            _need(_one(first,"SELECT count(*) FROM "+SCHEMA+".revoked WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",_keys(v))==(0,))
            first.rollback()
            check("bound_negative_revocation_rollback_and_scope_reset",True)
            # The revocation trigger takes FOR UPDATE on the immutable binding.
            _scope(first,v);_need(_one(first,"SELECT count(*) FROM (SELECT job_id FROM "+SCHEMA+".binding WHERE (tenant_id,subject,job_id)=(%s,%s,%s) FOR SHARE) locked",_keys(v))==(1,))
            holder=_one(first,"SELECT pg_backend_pid()")[0]
            waiter=_one(second,"SELECT pg_backend_pid()")[0];second.commit()
            ready=threading.Event();result=[]
            def revoke():
                try:
                    _scope(second,v)
                    second.execute("SET LOCAL lock_timeout='8s'")
                    ready.set()
                    second.execute("INSERT INTO "+SCHEMA+".revoked(tenant_id,subject,job_id) VALUES (%s,%s,%s)",_keys(v))
                    second.commit()
                    result.append(True)
                except Exception:
                    second.rollback();result.append(False)
            worker=threading.Thread(target=revoke)
            worker.start()
            try:
                _need(ready.wait(2))
                end=time.monotonic()+3
                blocked=False
                while time.monotonic()<end:
                    if holder in _one(first,"SELECT pg_blocking_pids(%s)",(waiter,))[0]:
                        blocked=True;break
                    time.sleep(.03)
                _need(blocked and not result)
                check("bound_negative_actual_revocation_waits_for_binding_lock",True)
            finally:
                first.rollback();worker.join(9)
            _need(not worker.is_alive() and result==[True])
            _need(_clean(first) and _clean(second));_scope(first,v)
            _need(_one(first,"SELECT count(*) FROM "+SCHEMA+".revoked WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",_keys(v))==(1,))
            first.rollback()
            check("bound_negative_actual_revocation_durable_only_after_lock_release",True)
    finally:
        panel.switch("smarton_admin")

def run_bound_negatives(panel,*,approval_fd,expected_approval_sha,native_approval_fd,expected_native_sha,expected_native_request_sha,observed,lease_until,launch_until,check,case):
    """Negative-only candidate; separate review of actual composed source required."""
    _need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    _need(os.getenv("SMARTON_CURRENT115_NATIVE_A01_BOUND_NEGATIVE_ONLY")=="yes")
    _need(case in ("expiry","revocation"))
    native_approval=approval_from_root_fd(native_approval_fd,expected_sha256=expected_native_sha,
        expected_archive_plan_sha256=PLAN,expected_request_sha256=expected_native_request_sha,now=int(time.time()))
    path=panel.native_approval_path
    mounted=path.lstat();actual=os.fstat(native_approval_fd)
    _need(stat.S_ISREG(mounted.st_mode) and (mounted.st_dev,mounted.st_ino)==(actual.st_dev,actual.st_ino)
          and panel.native_approval_sha==expected_native_sha)
    d=json.loads(panel.cmd("docker","inspect",panel.container))[0]
    _need(sum(1 for m in d["Mounts"] if m["Type"]=="bind" and m["Source"]==str(path.parent) and m["RW"] is False)==1)
    nets=d["NetworkSettings"]["Networks"]
    _need(d["Id"]==panel.container and d["State"]["Running"] is True and not d["HostConfig"]["PortBindings"]
          and str(native_approval.cidr)==panel.cidr and len(nets)==1
          and next(iter(nets.values()))["IPAddress"]==panel.ip
          and d["Config"]["Labels"].get("smarton.scratch.native-a01-launch") is not None)
    net=next(iter(nets))
    network=json.loads(panel.cmd("docker","network","inspect",net))[0]
    _need(network["Internal"] is True and network["IPAM"]["Config"][0]["Subnet"]==panel.cidr)
    candidate=binding_from_root_fd(approval_fd,expected_sha256=expected_approval_sha,native_approval=native_approval,observed=observed,now=int(time.time()),lease_until=lease_until,launch_until=launch_until)
    v=json.loads(candidate.canonical_record)
    with panel.admin_connect("smarton") as c:
        actual_lease,actual_launch=_locked_actual(c,v,native_approval)
        _need(actual_lease==lease_until and actual_launch==launch_until)
        _enroll(panel,v,candidate.approval_sha256)
    check("bound_negative_actual_locked_launch_and_root_scope_enrolled",True)
    with _actual_runtime_acl(panel):
        for field,value in (("t","wrong"),("w","wrong"),("s",None),("j","e"*48),("m","wrong"),("g",2),("ep",2),("r","a"*64),("p","a"*64)):
            _denied(panel,v,"current",{field:value});check("bound_negative_wrong_"+field,True)
        _denied(panel,v,None);_denied(panel,v,"current",preset=True)
        for op in ("consume","consumed_current","arm","admit","current","unknown"):
            _denied(panel,v,op);check("bound_negative_no_broker_binding_"+op,True)
        # Separate prospective native requests, never renew or reuse a scope.
        if case=="expiry":
            delay=v["expires_at"]-time.time()
            _need(0<delay<=30)
            if delay>0:time.sleep(delay+.1)
            _denied(panel,v,"current");_denied(panel,v,"unknown")
            check("bound_negative_expiry_and_unknown_without_durable_send",True)
        else:
            _need(time.time()<v["expires_at"])
            _revoke_race(panel,v,check)
            _need(time.time()<v["expires_at"])
            _denied(panel,v,"current");_denied(panel,v,"unknown")
            check("bound_negative_revoked_current_scope_and_unknown_without_durable_send",True)
    with panel.admin_connect("smarton") as c:
        _need(_state(c,v)==(1,0,0,0,0,0,0))
    check("bound_negative_zero_dispatch_usage_send_enable_and_observation",True)
