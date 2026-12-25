"""Actual PG16 SQL callbacks + local distinct-UID IPC, metadata only."""
import json,os,shutil,subprocess,sys,tempfile,time
from dataclasses import asdict,replace
from pathlib import Path
import psycopg
from psycopg.conninfo import make_conninfo
import w07_service_harness as pg
from internal.runtime.gm_metadata_peer_proposal import PeerBinding,MetadataWitness
from internal.runtime.gm_sql_metadata_peer_proposal import ScopeMetadata,SQLMetadataPeerLock,MetadataLockDenied,static_peer_fields

PLAN="gm_plan_projector"
READ="customer_strategy_gm_custody_reader"
SOURCE_CUR="SELECT * FROM gm_full_witness_v1.source_current()"
CUSTODY_CUR="SELECT * FROM gm_full_witness_v1.observe_current()"

def run(admin,db,authority,sha,cs,privsha,expiry,seal,source_tuple,refs):
    assert os.getenv("GM_SQL_PEER_CALLBACK_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    k=authority.key
    checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    mig=pg.ROOT/"internal/db"
    up=(mig/"gm_commitment_full_witness_current_v1.proposal.sql").read_text()
    down=(mig/"gm_commitment_full_witness_current_v1_down.proposal.sql").read_text()
    with admin() as c:
        orig=c.execute("SELECT pg_get_functiondef('gm_full_witness_v1.role_exact(name)'::regprocedure)").fetchone()[0]
        c.commit();c.execute(up,prepare=False);c.commit();c.execute(down,prepare=False);c.commit()
        check("callback_down_restores_exact_allowlist",c.execute("SELECT pg_get_functiondef('gm_full_witness_v1.role_exact(name)'::regprocedure)= %s,to_regprocedure('gm_full_witness_v1.source_current()') IS NULL,to_regprocedure('gm_full_witness_v1.observe_current()') IS NULL",(orig,)).fetchone()==(True,True,True))
        c.commit();c.execute(up,prepare=False);c.commit()
    with db(PLAN) as s:check("source_current_no_full_lock_default_denies",s.execute(SOURCE_CUR).fetchall()==[])
    with db(READ) as r:check("custody_current_no_observation_default_denies",r.execute(CUSTODY_CUR).fetchall()==[])
    require_form2=os.getenv("GM_SQL_PEER_FORM2_ONLY")=="yes"
    scope=ScopeMetadata(sha,cs,privsha,seal,source_tuple,refs["versioned_brand_facts"],refs["approved_goals_caps"],expiry,require_form2)
    def binding(s=scope):
        fields=static_peer_fields(s,min(int(time.time())+60,expiry))
        return PeerBinding(101,102,103,201,202,203,**fields)
    def adapter(side,s=scope,role=None,enabled=True):
        return SQLMetadataPeerLock(side=side,scope=s,expected_database=pg.DB,
            connections=lambda:pg.connect(role or (PLAN if side=="source" else READ),pg.ROLES[role or (PLAN if side=="source" else READ)]),enabled=enabled,custody_wait_seconds=20)
    def reject(lock,b):
        try:
            with lock(b):pass
        except MetadataLockDenied:return True
        return False
    b=binding();expected=MetadataWitness(b.enrollment_sha256,b.custody_sha256,b.scope_sha256,b.witness_sha256,b.expires_at,False,False)
    check("disabled_adapter_denies",reject(adapter("source",enabled=False),b))
    check("wrong_static_scope_denies",reject(adapter("source"),replace(b,scope_sha256="0"*64)))
    check("wrong_database_principal_denies",reject(adapter("source",role=READ),b))
    if not require_form2:
        managed=replace(scope,require_form2=True)
        check("legacy_fixture_cannot_claim_required_current_form2",reject(adapter("source",s=managed),binding(managed)))
    else:
        with admin() as c:
            account,gr,bg,receipt=c.execute("""SELECT l.account,l.grant_generation,l.binding_generation,l.source_receipt_sha256
              FROM snapshot_v1.a13_ga4_lineage l JOIN gm_commitment_v1.enrollment e ON e.tenant=l.tenant_id AND e.subject=l.subject
              WHERE EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='A13_attribution_evidence' AND x->>3=l.job_id AND x->>4=l.lease_generation::text)""").fetchone()
            gen=c.execute("""SELECT max(credential_generation) FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s""",(k.tenant,k.subject,account,gr,bg)).fetchone()[0]
            original=c.execute("SELECT request_sha256,response_sha256,observed_at,recorded_at FROM snapshot_v1.ga4_live_setup_proof WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(k.tenant,k.subject,receipt)).fetchone()
            c.execute("SET LOCAL session_replication_role=replica")
            c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(k.tenant,k.subject,receipt))
        check("required_current_form2_adapter_denies_missing_setup",reject(adapter("source"),b))
        with admin() as c:
            c.execute("SET LOCAL session_replication_role=replica")
            c.execute("INSERT INTO snapshot_v1.ga4_live_setup_proof(tenant_id,subject,receipt_sha256,request_sha256,response_sha256,observed_at,recorded_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",(k.tenant,k.subject,receipt,*original))
        with db(PLAN) as c:
            check("actual_current_form2_fixture_restored",c.execute("SELECT * FROM gm_form2_v1.current()").fetchall()==[(sha,expiry,True,False,False)])
    with adapter("source")(b) as source_current:
        check("actual_fixed_source_sql_callback",source_current()==expected)
        if require_form2:
            blocked=False
            try:
                with admin() as c:
                    c.execute("SET LOCAL lock_timeout='250ms'")
                    c.execute("SELECT 1 FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s AND credential_generation=%s FOR UPDATE",(k.tenant,k.subject,account,gr,bg,gen)).fetchall()
            except psycopg.errors.LockNotAvailable:blocked=True
            check("actual_form2_credential_lock_waits_during_source_callback",blocked)
        with adapter("custody")(b) as custody_current:
            check("actual_fixed_independent_custody_sql_callback",custody_current()==expected)
            check("repeat_nonconsuming_custody_current",custody_current()==expected)
            check("repeat_source_current_same_tx",source_current()==expected)
        check("closed_custody_callback_denies",custody_current() is None)
        check("source_current_while_source_tx_still_live",source_current()==expected)
    check("closed_source_callback_denies",source_current() is None)
    with db(READ) as r:check("new_custody_transaction_cannot_reuse_consumed_callback",r.execute(CUSTODY_CUR).fetchall()==[])
    # Real source backend exit makes custody current and finish deny.
    s=pg.connect(PLAN,pg.ROLES[PLAN])
    try:
        assert len(s.execute("SELECT * FROM gm_full_witness_v1.publish()").fetchall())==1
        failed=False
        try:
            with adapter("custody")(b) as current:
                check("custody_observed_actual_live_source_before_exit",current()==expected)
                s.close();time.sleep(.15)
                check("source_backend_exit_denies_callback",current() is None)
        except MetadataLockDenied:failed=True
        check("custody_context_exit_denies_dead_source",failed)
    finally:
        if not s.closed:s.close()
    # Actual root-supervised distinct OS peers, each reads only own synthetic
    # DB credential FD and independently checks live SQL transaction witness.
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp,0o755)
        ca=str(Path(tmp)/"fixture-db-ca.pem")
        shutil.copyfile(os.environ["ROLE052_TEST_CA"],ca);os.chmod(ca,0o644)
        def root_file(name,value):
            staging=Path(tmp)/(name+".staging");target=Path(tmp)/name
            fd=os.open(staging,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as out:out.write(value)
            try:subprocess.run(["sudo","-n","install","-m","0400","-o","root","-g","root",str(staging),str(target)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            finally:staging.unlink()
            return str(target)
        config=root_file("scope.json",json.dumps({"scope":asdict(scope),"database":pg.DB},sort_keys=True,separators=(",",":")))
        def secret(role,name):
            return root_file(name,make_conninfo(host=pg.HOST,port=pg.PORT,dbname=pg.DB,user=role,password=pg.ROLES[role],sslmode="verify-full",sslrootcert=ca,connect_timeout=5))
        source_secret=secret(PLAN,"source.dsn");custody_secret=secret(READ,"custody.dsn")
        cmd=["sudo","-n","env","-i","PATH=/usr/bin:/bin",f"PYTHONPATH={pg.ROOT}",sys.executable,
             str(pg.ROOT/"tests/postgres/gm_sql_peer_ipc_supervisor.py"),config,source_secret,custody_secret]
        try:
            proc=subprocess.run(cmd,timeout=90,check=True,capture_output=True,text=True)
            result=json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception:raise AssertionError("actual separate UID SQL metadata peer unavailable") from None
        ok=(result.get("actual_separate_uid_sql_metadata_peer") is True and result.get("exit_success") is True and result.get("raw") is False and {x.get("side") for x in result["results"]}=={"source","custody"} and all(x.get("ok") is True and x.get("both_false") is True for x in result["results"]))
        if not ok:print(json.dumps({"peer_fixture_diagnostic_only":result}))
        check("actual_distinct_uid_kernel_peer_and_separate_db_transactions",ok)
    with admin() as c:
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(authority.key.job_id,)*3).fetchone()==(0,0,0))
    print(json.dumps({"gm_sql_metadata_peer_pg16":True,"checks":checks,"passed":len(checks),"actual_separate_uid_peer":True,"legacy_canonical_metadata_only":not require_form2,"current_form2_metadata_only":require_form2,"managed_manifest_authorized":False,"source_access_authorized":False,"storage_read_authorized":False,"external_provider_calls":0}))
