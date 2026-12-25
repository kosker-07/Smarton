"""Actual form2 same enrolled A13 receipt/latest credential proof, no raw."""
import json,os
from hashlib import sha256
import psycopg
import w07_service_harness as pg

PLAN="gm_plan_projector"
FORM="SELECT * FROM gm_form2_v1.current()"
LEGACY="SELECT * FROM gm_projection_v1.source_parity()"

def run(admin,db,authority,sha,accepted,expected_legacy):
    assert os.getenv("GM_GA4_FORM2_PARITY_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    k=authority.key;checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    mig=pg.ROOT/"internal/db"
    up=(mig/"gm_commitment_form2_current_v1.proposal.sql").read_text()
    down=(mig/"gm_commitment_form2_current_v1_down.proposal.sql").read_text()
    a13=accepted["A13_attribution_evidence"]
    with admin() as c:
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check("stateless_form2_reverse_keeps_legacy_projection",c.execute("SELECT to_regnamespace('gm_form2_v1') IS NULL,to_regprocedure('gm_projection_v1.source_parity()') IS NOT NULL").fetchone()==(True,True))
        c.commit();c.execute(up,prepare=False);c.commit()
        check("stateless_form2_reapply",c.execute("SELECT to_regprocedure('gm_form2_v1.current()') IS NOT NULL").fetchone()==(True,))
        expiry=c.execute("SELECT expiry FROM gm_commitment_v1.enrollment").fetchone()[0]
        account,gr,bg,receipt=c.execute("SELECT account,grant_generation,binding_generation,source_receipt_sha256 FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a13[0],a13[1])).fetchone()
        f=c.execute("SELECT form,credential_generation,credential_sha256 FROM snapshot_v1.ga4_live_request_form WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(k.tenant,k.subject,receipt)).fetchone()
        check("actual_a13_lineage_receipt_form2",f is not None and f[0]==2)
        proof_row=c.execute("SELECT request_sha256,response_sha256,observed_at,recorded_at FROM snapshot_v1.ga4_live_setup_proof WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(k.tenant,k.subject,receipt)).fetchone()
        cred=c.execute("""SELECT property_id,stream_id,credential_generation,credential_sha256,active,expires_at
          FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s ORDER BY credential_generation DESC LIMIT 1""",(k.tenant,k.subject,account,gr,bg)).fetchone()
        check("actual_form2_setup_and_current_credential",proof_row is not None and cred is not None and cred[2:4]==f[1:] and cred[4] is True)
    expected=[(sha,expiry,True,False,False)]
    def read(stmt=FORM):
        with db(PLAN) as c:return c.execute(stmt).fetchall()
    check("exact_current_form2_prerequisite",read()==expected)
    check("canonical_legacy_parity_unchanged",read(LEGACY)==expected_legacy)
    with db(PLAN) as c:
        check("form2_no_direct_credential_or_helper_acl",c.execute("""SELECT NOT has_schema_privilege(current_user,'snapshot_v1','USAGE'),
          NOT has_any_column_privilege(current_user,(SELECT oid FROM pg_class WHERE relname='ga4_live_credential' AND relnamespace=(SELECT oid FROM pg_namespace WHERE nspname='snapshot_v1')),'SELECT,INSERT,UPDATE,REFERENCES'),
          NOT has_function_privilege(current_user,'gm_form2_v1.binding_exact(text,text,text,bigint,bigint)','EXECUTE')""").fetchone()==(True,True,True))
    args=(k.tenant,k.subject,account,gr,bg)
    # Actual independent credential-generation insertion blocked while source
    # current proof holds canonical scope/credential locks.
    def rotate(c):
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.connector_subject',%s,true)",(k.tenant,k.subject))
        c.execute("""INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,
          credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s)""",
          (*args,cred[0],cred[1],cred[2]+1,sha256(b"fictional superseding credential metadata").digest(),cred[5]))
    with db(PLAN) as s:
        check("locked_current_form2",s.execute(FORM).fetchall()==expected)
        blocked=False
        try:
            with db("ga4_binding_approver") as c:
                c.execute("SET LOCAL lock_timeout='250ms'");rotate(c)
        except psycopg.errors.LockNotAvailable:blocked=True
        check("actual_credential_generation_rotation_waits",blocked)
    with db("ga4_binding_approver") as c:rotate(c)
    check("actual_latest_credential_rotation_denies_old_form2",read()==[])
    check("legacy_canonical_proof_does_not_claim_form2",read(LEGACY)==expected_legacy)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("DELETE FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s AND credential_generation=%s",(*args,cred[2]+1))
    check("fixture_original_current_credential_restored",read()==expected)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.ga4_live_credential SET active=false WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s AND credential_generation=%s",(*args,cred[2]))
    check("inactive_current_credential_denies",read()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.ga4_live_credential SET active=true WHERE tenant_id=%s AND subject=%s AND account=%s AND grant_generation=%s AND binding_generation=%s AND credential_generation=%s",(*args,cred[2]))
    check("fixture_active_current_credential_restored",read()==expected)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.ga4_live_setup_proof SET request_sha256=%s WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(b"\x00"*32,k.tenant,k.subject,receipt))
    check("wrong_exact_setup_request_hash_denies",read()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.ga4_live_setup_proof SET request_sha256=%s WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(proof_row[0],k.tenant,k.subject,receipt))
    check("fixture_original_setup_hash_restored",read()==expected)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",(k.tenant,k.subject,receipt))
    check("missing_setup_proof_denies_form2",read()==[])
    check("legacy_current_without_form2_is_not_managed_proof",read(LEGACY)==expected_legacy)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("INSERT INTO snapshot_v1.ga4_live_setup_proof(tenant_id,subject,receipt_sha256,request_sha256,response_sha256,observed_at,recorded_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",(k.tenant,k.subject,receipt,*proof_row))
    check("fixture_original_setup_proof_restored",read()==expected)
    with admin() as c:
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*3).fetchone()==(0,0,0))
    print(json.dumps({"gm_form2_current_pg16":True,"checks":checks,"passed":len(checks),"current_form2_tested":True,"managed_manifest_authorized":False,"source_access_authorized":False,"storage_read_authorized":False,"external_provider_calls":0}))
