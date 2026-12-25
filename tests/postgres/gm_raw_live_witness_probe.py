"""Actual disposable signed/locked managed GM form2 + independent live witness.

No raw profile/store access, no provider dispatch. The existing real kernel
peer supervisor is reused with distinct offline fixture role credentials.
"""
from dataclasses import asdict
from hashlib import sha256
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
import psycopg
from psycopg.conninfo import make_conninfo
import w07_service_harness as pg
import customer_run_case as customer
from internal.runtime.gm_raw_sql_peer_proposal import RawScopeMetadata,SQLRawPurposePeerLock,raw_peer_fields
from internal.runtime.gm_metadata_peer_proposal import PeerBinding
from internal.runtime.gm_sql_metadata_peer_proposal import MetadataLockDenied

PLAN = "gm_plan_projector"
CUSTODY = "gm_raw_storage_witness"
OLD_CUSTODY = "customer_strategy_gm_custody_reader"
ROLES = ("gm_raw_owner_approver","gm_raw_source_approver","gm_raw_storage_approver")
UP = "gm_raw_live_witness_v1.proposal.sql"
DOWN = "gm_raw_live_witness_v1_down.proposal.sql"

def prepare(admin, db, authority, digest, base, custody, base_expiry, expiry, check):
    assert os.getenv("GM_RAW_LIVE_WITNESS_ONLY") == "yes"
    assert os.getenv("GITHUB_ACTIONS") == "true"
    assert (pg.HOST, pg.DB, pg.ADMIN_USER) == ("127.0.0.1","smarton_w07_service","smarton_ci")
    k = authority.key
    migrations = pg.ROOT / "internal/db"
    with admin() as c:
        customer._logins(c,(CUSTODY,))
        c.execute((migrations/UP).read_text(),prepare=False);c.commit()
        c.execute((migrations/DOWN).read_text(),prepare=False);c.commit()
        check("raw_live_empty_reverse",c.execute("SELECT to_regnamespace('gm_raw_live_v1') IS NULL").fetchone()==(True,))
        c.commit();c.execute((migrations/UP).read_text(),prepare=False);c.commit()
        row = c.execute("""SELECT l.account,l.grant_generation,l.binding_generation,l.source_receipt_sha256,f.credential_generation,f.credential_sha256
          FROM snapshot_v1.a13_ga4_lineage l JOIN gm_commitment_v1.enrollment e ON (e.tenant,e.subject)=(l.tenant_id,l.subject)
          JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(l.tenant_id,l.subject,l.source_receipt_sha256)
          WHERE f.form=2 AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='A13_attribution_evidence'
             AND (x->>3,(x->>4)::bigint,x->>5,x->>2,x->>1)=(l.job_id,l.lease_generation,l.worker_actor,l.output_sha256,l.artifact_receipt_id))""").fetchone()
        assert row is not None, "actual enrolled form2 fixture"
        c.execute("""INSERT INTO gm_raw_live_v1.source_row(scope_sha,base_sha,tenant,subject,account,grant_generation,binding_generation,receipt_sha,credential_generation,credential_sha,base_expiry,expiry)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(digest,base,k.tenant,k.subject,*row,base_expiry,expiry))
        c.commit()
    with db(PLAN) as c:
        check("raw_live_requires_actual_quorum",c.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(False,))
    with db(CUSTODY) as c:
        check("raw_live_register_requires_actual_quorum",c.execute("SELECT gm_raw_live_v1.register(%s)",(digest,)).fetchone()==(False,))
    return RawScopeMetadata(base,custody,digest,42001,42002,expiry),row

def run(admin,db,authority,marker,check):
    scope,row=marker; digest=scope.raw_scope_sha256; k=authority.key
    def call(role,name,arg=digest):
        with db(role) as c:return c.execute("SELECT gm_raw_live_v1."+name+"(%s)",(arg,)).fetchone()
    def denied(role,stmt,args=()):
        try:
            with db(role) as c:c.execute(stmt,args)
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    check("raw_live_old_custody_not_new_role",denied(OLD_CUSTODY,"SELECT gm_raw_live_v1.register(%s)",(digest,)))
    check("raw_live_source_no_direct_raw",denied(PLAN,"SELECT * FROM profile_v1.profile_version"))
    check("raw_live_custody_no_direct_scope",denied(CUSTODY,"SELECT * FROM gm_raw_purpose_v1.enrollment"))
    check("raw_live_custody_no_direct_credential",denied(CUSTODY,"SELECT * FROM snapshot_v1.ga4_live_credential"))
    check("raw_live_custody_no_extension",denied(CUSTODY,"SELECT * FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.source_row')"))
    check("raw_live_no_source_registration",call(CUSTODY,"register")==(False,))
    check("raw_live_wrong_scope",call(PLAN,"publish","0"*64)==(False,))
    with db(PLAN) as c:
        args=(digest,scope.enrollment_sha256,scope.custody_sha256,42001,42002,scope.enrollment_expires_at)
        stmt="SELECT gm_raw_live_v1.binding_matches(%s,%s,%s,%s,%s,%s)"
        check("raw_live_fixed_exact_binding",c.execute(stmt,args).fetchone()==(True,))
        check("raw_live_wrong_uid_binding",c.execute(stmt,(*args[:4],42003,args[5])).fetchone()==(False,))
        check("raw_live_wrong_base_binding",c.execute(stmt,(args[0],"0"*64,*args[2:])).fetchone()==(False,))
        check("raw_live_wrong_custody_binding",c.execute(stmt,(*args[:2],"0"*64,*args[3:])).fetchone()==(False,))
        check("raw_live_wrong_expiry_binding",c.execute(stmt,(*args[:5],args[5]+1)).fetchone()==(False,))
    b=PeerBinding(scope.source_uid,101,102,scope.custody_uid,201,202,**raw_peer_fields(scope,min(int(time.time())+60,scope.enrollment_expires_at)))
    def unverified_factory():
        return psycopg.connect(host=pg.HOST,port=pg.PORT,user=PLAN,password=pg.ROLES[PLAN],dbname=pg.DB,sslmode="require")
    with unverified_factory() as c:
        check("raw_live_actual_unverified_tls_fixture",c.info.get_parameters().get("sslmode")=="require"
              and c.execute("SELECT current_user,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone()==(PLAN,True))
    insecure=SQLRawPurposePeerLock(side="source",scope=scope,expected_database=pg.DB,enabled=True,connections=unverified_factory)
    try:
        with insecure(b):pass
    except MetadataLockDenied:tls_denied=True
    else:tls_denied=False
    check("raw_live_unverified_tls_factory_denied",tls_denied)
    def verified_factory():
        return psycopg.connect(host=pg.HOST,port=pg.PORT,user=PLAN,password=pg.ROLES[PLAN],dbname=pg.DB,
                             sslmode="verify-full",sslrootcert=os.environ["ROLE052_TEST_CA"])
    adapter=SQLRawPurposePeerLock(side="source",scope=scope,expected_database=pg.DB,enabled=True,connections=verified_factory)
    try:
        with adapter(b) as current:
            witness=current()
            check("raw_live_actual_verified_tls_source_adapter",witness is not None and witness.source_access_authorized is False and witness.storage_read_authorized is False)
    except MetadataLockDenied as exc:
        # Fixed adapter reason only, never driver text.
        raise AssertionError("raw_live_verified_tls_source_adapter: "+str(exc)) from None
    account,grant,binding,receipt,generation,credential=row
    with admin() as c:
        original=c.execute("SELECT request_sha256,response_sha256,observed_at,recorded_at FROM snapshot_v1.ga4_live_setup_proof WHERE (tenant_id,subject,receipt_sha256)=(%s,%s,%s)",(k.tenant,k.subject,receipt)).fetchone()
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE (tenant_id,subject,receipt_sha256)=(%s,%s,%s)",(k.tenant,k.subject,receipt))
    with db(PLAN) as s:
        old=s.execute("SELECT * FROM gm_full_witness_v1.publish()").fetchall()
        check("old_full_witness_without_form2_never_raw_ready",len(old)==1 and old[0][-2:]==(False,False))
        check("raw_live_publish_denies_missing_form2",s.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(False,))
        check("raw_live_custody_cannot_register_old_full_witness",call(CUSTODY,"register")==(False,))
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("INSERT INTO snapshot_v1.ga4_live_setup_proof(tenant_id,subject,receipt_sha256,request_sha256,response_sha256,observed_at,recorded_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",(k.tenant,k.subject,receipt,*original))
    with db(PLAN) as s:
        check("raw_live_actual_post_form2_managed_publish",s.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(True,))
        check("raw_live_actual_current_full_credential_locked",s.execute("SELECT gm_raw_live_v1.source_current(%s)",(digest,)).fetchone()==(True,))
        check("raw_live_independent_custody_sees_exact_marker",call(CUSTODY,"custody_ready")==(True,))
        blocked=False
        try:
            with db(ROLES[0]) as c:
                c.execute("SET LOCAL lock_timeout='200ms'")
                c.execute("SELECT gm_raw_purpose_v1.decide(%s,'revoke')",(digest,))
        except psycopg.errors.LockNotAvailable:blocked=True
        check("raw_live_actual_raw_revoke_serializes",blocked)
        blocked=False
        try:
            with db("customer_strategy_limit_admin") as c:
                c.execute("SET LOCAL lock_timeout='200ms'")
                c.execute("SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)",(k.subject,customer._run["key"]))
        except psycopg.errors.LockNotAvailable:blocked=True
        check("raw_live_actual_manifest_revoke_serializes",blocked)
        blocked=False
        try:
            with admin() as c:
                c.execute("SET LOCAL lock_timeout='200ms'")
                c.execute("SELECT 1 FROM snapshot_v1.ga4_live_credential WHERE (tenant_id,subject,account,grant_generation,binding_generation,credential_generation)=(%s,%s,%s,%s,%s,%s) FOR UPDATE",(k.tenant,k.subject,account,grant,binding,generation))
        except psycopg.errors.LockNotAvailable:blocked=True
        check("raw_live_actual_credential_update_serializes",blocked)
    check("raw_live_marker_released_on_source_exit",call(CUSTODY,"custody_ready")==(False,))
    mode=os.getenv("GM_RAW_LIVE_WITNESS_MODE","peer")
    if mode=="aba":
        # Registration is observed in a separate committed transaction; same
        # transaction cannot lock its own new registration. Reopened source
        # with new XID cannot resurrect the exact old registration.
        with db(PLAN) as s:
            assert s.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(True,)
            with db(CUSTODY) as c:
                c.execute("SET LOCAL lock_timeout='3s'")
                check("raw_live_actual_registration",c.execute("SELECT gm_raw_live_v1.register(%s)",(digest,)).fetchone()==(True,))
                check("raw_live_uncommitted_registration_denied",c.execute("SELECT gm_raw_live_v1.custody_begin(%s)",(digest,)).fetchone()==(False,))
            check("raw_live_committed_registration_alone_not_custody_proof",s.execute("SELECT gm_raw_live_v1.observe_custody(%s)",(digest,)).fetchone()==(False,))
            with db(CUSTODY) as c:
                check("raw_live_committed_custody_begin",c.execute("SELECT gm_raw_live_v1.custody_begin(%s)",(digest,)).fetchone()==(True,))
                check("raw_live_committed_custody_current",c.execute("SELECT gm_raw_live_v1.custody_current(%s)",(digest,)).fetchone()==(True,))
                check("raw_live_source_current_with_live_custody",s.execute("SELECT gm_raw_live_v1.source_current(%s)",(digest,)).fetchone()==(True,))
                observed=s.execute("SELECT gm_raw_live_v1.observe_custody(%s)",(digest,)).fetchone()
                if observed!=(True,):
                    # Disposable synthetic proof diagnostics, no identifiers.
                    with admin() as a:
                        diag=a.execute("""SELECT count(*),bool_and(NOT multi),bool_and(modes=ARRAY['For Update']::text[]),
                          bool_and(EXISTS(SELECT 1 FROM pg_stat_activity t WHERE t.pid=p.pids[1] AND t.usename='gm_raw_storage_witness')),
                          bool_and((SELECT count(*) FROM pg_locks l WHERE l.pid=p.pids[1] AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid IN (726485108::oid,726485109::oid) AND l.objsubid=1)=2)
                          FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.registration') p""").fetchone()
                        print(json.dumps({"raw_live_custody_observer_fixture_diagnostic":diag}))
                check("raw_live_independent_source_observes_actual_custody_locker",observed==(True,))
                s.commit()
                check("raw_live_source_exit_denies_custody_current",c.execute("SELECT gm_raw_live_v1.custody_current(%s)",(digest,)).fetchone()==(False,))
                check("raw_live_new_source_cannot_resurrect",s.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(True,) and c.execute("SELECT gm_raw_live_v1.custody_current(%s)",(digest,)).fetchone()==(False,))
                check("raw_live_failed_finish_denied",c.execute("SELECT gm_raw_live_v1.custody_finish(%s)",(digest,)).fetchone()==(False,))
            with db(CUSTODY) as c:
                check("raw_live_aba_begin_denied",c.execute("SELECT gm_raw_live_v1.custody_begin(%s)",(digest,)).fetchone()==(False,))
                with admin() as a:
                    check("raw_live_failed_aba_has_no_custody_locker",a.execute("SELECT count(*) FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.registration')").fetchone()==(0,))
        check("raw_live_registration_never_reused",call(CUSTODY,"register")==(False,))
    else:
        # Actual product metadata peer entry: two kernel UIDs, isolated
        # fixture TLS DB passwords, exact root-owned inherited binding.
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp,0o755)
            ca_text=Path(os.environ["ROLE052_TEST_CA"]).read_text()
            def root_file(name,value,mode="0400"):
                staging=Path(tmp)/(name+".staging");target=Path(tmp)/name
                fd=os.open(staging,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,"w") as out:out.write(value)
                try:subprocess.run(["sudo","-n","install","-m",mode,"-o","root","-g","root",str(staging),str(target)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                finally:staging.unlink()
                return str(target)
            ca=root_file("fixture-db-ca.pem",ca_text,mode="0444")
            config=root_file("scope.json",json.dumps({"kind":"gm-raw-live-metadata-v1","scope":asdict(scope),"database":pg.DB,
                "host":pg.HOST,"port":int(pg.PORT),"ca_sha256":sha256(ca_text.encode("ascii")).hexdigest()},sort_keys=True,separators=(",",":")))
            def secret(role,name):
                return root_file(name,make_conninfo(host=pg.HOST,port=pg.PORT,dbname=pg.DB,user=role,password=pg.ROLES[role],sslmode="verify-full",connect_timeout=5))
            cmd=["sudo","-n","env","-i","PATH=/usr/bin:/bin",f"PYTHONPATH={pg.ROOT}",sys.executable,str(pg.ROOT/"tests/postgres/gm_sql_peer_ipc_supervisor.py"),config,secret(PLAN,"source.dsn"),secret(CUSTODY,"custody.dsn"),ca]
            proc=subprocess.run(cmd,timeout=90,check=True,capture_output=True,text=True)
            result=json.loads(proc.stdout.strip().splitlines()[-1])
            ok=(result.get("actual_separate_uid_sql_metadata_peer") is True and result.get("exit_success") is True and result.get("raw") is False and {x.get("side") for x in result["results"]}=={"source","custody"} and all(x.get("ok") is True and x.get("both_false") is True and x.get("diagnostic_only",{}).get("actual_raw_product_launch_entry") is True for x in result["results"]))
            if not ok:print(json.dumps({"raw_live_peer_diagnostic_only":result}))
            check("raw_live_actual_kernel_peer_sql_metadata",ok)
        with admin() as c:
            check("raw_live_durable_exact_custody_finish",c.execute("SELECT count(*)=1 AND bool_and(finished_at IS NOT NULL) FROM gm_raw_live_v1.registration").fetchone()==(True,))
        with db(PLAN) as s:
            check("raw_live_new_source_still_cannot_replay_custody",s.execute("SELECT gm_raw_live_v1.publish(%s)",(digest,)).fetchone()==(True,) and call(CUSTODY,"register")==(False,) and call(CUSTODY,"custody_begin")==(False,))
    with db(ROLES[1]) as c:check("raw_live_actual_independent_revoke",c.execute("SELECT gm_raw_purpose_v1.decide(%s,'revoke')",(digest,)).fetchone()==(True,))
    check("raw_live_after_revoke_denied",call(PLAN,"publish")==(False,))
    with admin() as c:
        try:c.execute((pg.ROOT/"internal/db"/DOWN).read_text(),prepare=False)
        except psycopg.errors.RaiseException as exc:c.rollback();check("raw_live_populated_rollback_refused",exc.diag.message_primary=="nonempty raw live witness history")
        else:raise AssertionError("raw live witness populated rollback accepted")
        check("raw_live_no_gm_hold_attempt_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*3).fetchone()==(0,0,0))
    # The originating test accumulates independent actual approvals as well;
    # do not equate total checks with completion or accepted raw authority.
    return {"gm_raw_live_pg16":True,"mode":mode,"actual_source_access":False,"storage_read_authorized":False,"execution_authorized":False,"current_form2_live_metadata_only":True,"external_provider_calls":0}
