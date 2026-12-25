"""Actual disposable PG16 canonical six-source parity under independent shared gate."""
import json,os,secrets
import psycopg
from psycopg import sql
import w07_service_harness as pg

PLAN="gm_plan_projector"
APP="customer_strategy_gm_custody_approver"
READ="customer_strategy_gm_custody_reader"
PROOF="SELECT * FROM gm_projection_v1.source_parity()"

def run(admin,db,repo,authority,sha,accepted,session_digest):
    assert os.getenv("GM_FULL_SOURCE_PARITY_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    k=authority.key;checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    mig=pg.ROOT/"internal/db"
    up=(mig/"gm_commitment_full_source_parity_v1.proposal.sql").read_text()
    down=(mig/"gm_commitment_full_source_parity_v1_down.proposal.sql").read_text()
    def catalog(c):
        return c.execute("""SELECT
        (SELECT md5(string_agg(pg_get_functiondef(p.oid)||coalesce(p.proacl::text,'')||p.proowner::text,'' ORDER BY p.oid::regprocedure::text))
          FROM pg_proc p WHERE p.pronamespace IN ('snapshot_v1'::regnamespace,'profile_v1'::regnamespace,'gm_commitment_v1'::regnamespace) AND p.prokind='f'),
        (SELECT md5(string_agg(p::text,'' ORDER BY p.schemaname,p.tablename,p.policyname)) FROM pg_policies p WHERE p.schemaname IN ('snapshot_v1','profile_v1')),
        (SELECT md5(string_agg(c.relname||coalesce(c.relacl::text,'')||c.relrowsecurity::text||c.relforcerowsecurity::text,'' ORDER BY c.relnamespace,c.relname))
         FROM pg_class c WHERE c.relnamespace IN ('snapshot_v1'::regnamespace,'profile_v1'::regnamespace))""").fetchone()
    with admin() as c:
        for role in (APP,READ):
            pg.ROLES[role]="fixture_"+secrets.token_hex(24)
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        for file in ("gm_custody_enrollment_v1.proposal.sql","gm_commitment_profile_parity_v1.proposal.sql","gm_commitment_tx_witness_v1.proposal.sql"):
            c.execute((mig/file).read_text(),prepare=False);c.commit()
        before=catalog(c);c.commit()
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check("stateless_parity_reverse_restores_exact_catalog",catalog(c)==before)
        c.commit();c.execute(up,prepare=False);c.commit()
        check("stateless_parity_reapply",c.execute("SELECT to_regprocedure('gm_projection_v1.source_parity()') IS NOT NULL").fetchone()==(True,))
        e=c.execute("SELECT seal,source_tuple,expiry,sources FROM gm_commitment_v1.enrollment").fetchone()
    refs={x[0]:x[2] for x in e[-1]}
    expected=[(sha,e[0],e[1],refs["versioned_brand_facts"],refs["approved_goals_caps"],e[2],True,False,False)]
    def proof():
        with db(PLAN) as c:return c.execute(PROOF).fetchall()
    check("actual_exact_six_canonical_sources_current",proof()==expected)
    check("repeat_exact_source_parity",proof()==expected)
    with db(PLAN) as c:
        check("shared_parity_transaction_exact",c.execute(PROOF).fetchall()==expected)
        check("shared_not_exclusive_source_root_lock",c.execute("""SELECT count(*) FILTER(WHERE mode='ShareLock'),count(*) FILTER(WHERE mode='ExclusiveLock') FROM pg_locks
          WHERE pid=pg_backend_pid() AND locktype='advisory' AND classid=0::oid AND objid=726485108::oid AND objsubid=1 AND granted""").fetchone()==(1,0))
        check("projector_no_raw_or_direct_source_table_acl",c.execute("""SELECT
          NOT has_schema_privilege(current_user,'snapshot_v1','USAGE'),NOT has_schema_privilege(current_user,'profile_v1','USAGE'),NOT has_schema_privilege(current_user,'gm_witness_ext','USAGE'),
          NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_projection_v1' AND p.proname<>'source_parity' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
          NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_projection_v1') AND c.relkind IN ('r','p','v','m','f') AND has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))""").fetchone()==(True,)*5)
    check("canonical_raw_preclaim_still_denied",repo.resolve(k,authority.scope_grant_id)==())
    if os.getenv("GM_GA4_FORM2_PARITY_ONLY")=="yes":
        from gm_form2_current_probe import run as form2_probe
        form2_probe(admin,db,authority,sha,accepted,expected)
        return
    if os.getenv("GM_SQL_PEER_FORM2_ONLY")=="yes":
        with admin() as c:
            c.execute((mig/"gm_commitment_form2_current_v1.proposal.sql").read_text(),prepare=False);c.commit()
        with db(PLAN) as c:
            if c.execute("SELECT * FROM gm_form2_v1.current()").fetchall()!=[(sha,e[2],True,False,False)]:
                raise AssertionError("actual exact current form2 prerequisite required")
    if os.getenv("GM_FULL_PROOF_WITNESS_ONLY")=="yes":
        from gm_full_proof_witness_probe import run as witness_probe
        witness_probe(admin,db,authority,sha,accepted)
        return
    # Reversible corruption/restore is DISPOSABLE FIXTURE ONLY, exact original
    # metadata restored between independent controls. No production writes.
    def mutate(name,table,field,where,args,new):
        with admin() as c:
            old=c.execute("SELECT "+field+" FROM snapshot_v1."+table+" WHERE "+where,args).fetchone()[0]
            c.execute("SET LOCAL session_replication_role=replica")
            assert c.execute("UPDATE snapshot_v1."+table+" SET "+field+"=%s WHERE "+where,(new,*args)).rowcount==1
        check(name+"_denies",proof()==[])
        with admin() as c:
            c.execute("SET LOCAL session_replication_role=replica")
            c.execute("UPDATE snapshot_v1."+table+" SET "+field+"=%s WHERE "+where,(old,*args))
        check(name+"_restored",proof()==expected)
    # Valid inactive-row shape; encrypted synthetic fixture fields are never
    # logged or decrypted. Restore exact old ciphertext only inside disposable DB.
    vault="deepseek_vault" if authority.provider=="deepseek" else "customer_api_vault"
    fields="key_ref,encryption_key_version,nonce,ciphertext,active,monthly_cap_minor"
    with admin() as c:
        original=c.execute("SELECT "+fields+" FROM snapshot_v1."+vault+" WHERE tenant_id=%s",(k.tenant,)).fetchone()
        c.execute("SET LOCAL session_replication_role=replica")
        try:changed=c.execute("UPDATE snapshot_v1."+vault+" SET ("+fields+")=ROW(NULL,NULL,NULL,NULL,false,NULL) WHERE tenant_id=%s",(k.tenant,)).rowcount
        except psycopg.Error:raise AssertionError("valid inactive fixture vault update") from None
        assert changed==1
    check("selected_vault_inactive_denies",proof()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        try:c.execute("UPDATE snapshot_v1."+vault+" SET ("+fields+")=ROW(%s,%s,%s,%s,%s,%s) WHERE tenant_id=%s",(*original,k.tenant))
        except psycopg.Error:raise AssertionError("exact synthetic fixture vault restore") from None
    check("selected_vault_inactive_restored",proof()==expected)
    with admin() as c:
        cap=c.execute("SELECT cap_minor FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    mutate("owner_cap_changed","owner_monthly_spend_policy","cap_minor","period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date",(),cap+1)
    mutate("gm_worker_inactive","membership","active","tenant_id=%s AND subject=%s",(k.tenant,k.worker_actor),False)
    mutate("viewer_inactive","membership","active","tenant_id=%s AND subject=%s",(k.tenant,k.subject),False)
    a01=accepted["A01_competitor_profile"];a02=accepted["A02_market_matrix"];a13=accepted["A13_attribution_evidence"];a14=accepted["A14_performance_report"]
    with admin() as c:
        producer,reviewer=c.execute("SELECT producer,reviewer FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(k.tenant,k.subject,a02[0])).fetchone()
    mutate("source_producer_inactive","membership","active","tenant_id=%s AND subject=%s",(k.tenant,producer),False)
    mutate("independent_a15_inactive","membership","active","tenant_id=%s AND subject=%s",(k.tenant,reviewer),False)
    mutate("source_role_grant_inactive","role_attempt_grant","active","tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a02[0],a02[1]),False)
    mutate("source_role_kill_switch","role_attempt_grant","kill_switch_clear","tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a14[0],a14[1]),False)
    with db("production_provider_revoker") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
        check("actual_prior_provider_revoked",c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a02[0],a02[1])).rowcount==1)
    check("prior_provider_revocation_denies",proof()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.production_provider_approval SET active=true WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a02[0],a02[1]))
    check("prior_provider_fixture_restored",proof()==expected)
    with admin() as c:
        account,gen=c.execute("SELECT account,grant_generation FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a13[0],a13[1])).fetchone()
    with db("connector_revoker") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.connector_subject',%s,true)",(k.tenant,k.subject))
        check("actual_ga4_connector_revoked",c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND account=%s AND source='ga4_firebase' AND generation=%s",(k.tenant,k.subject,account,gen)).rowcount==1)
    check("ga4_connector_revocation_denies",proof()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.connector_grant SET active=true WHERE tenant_id=%s AND subject=%s AND account=%s AND source='ga4_firebase' AND generation=%s",(k.tenant,k.subject,account,gen))
    check("ga4_connector_fixture_restored",proof()==expected)
    def revoke_intake(name,approval_table,revoke_table,receipt_role,function,source_job,kind):
        with admin() as c:
            receipt=c.execute("SELECT receipt_id FROM snapshot_v1."+approval_table+" WHERE tenant_id=%s AND subject=%s AND job_id=%s AND kind=%s",(k.tenant,k.subject,source_job,kind)).fetchone()[0]
        with db(receipt_role) as c:
            check(name+"_actual_revoke",c.execute("SELECT snapshot_v1."+function+"(%s,%s,%s)",(k.tenant,k.subject,receipt)).fetchone()==(True,))
        check(name+"_denies",proof()==[])
        with admin() as c:
            c.execute("SET LOCAL session_replication_role=replica")
            c.execute("DELETE FROM snapshot_v1."+revoke_table+" WHERE tenant_id=%s AND subject=%s AND receipt_id=%s",(k.tenant,k.subject,receipt))
        check(name+"_fixture_restored",proof()==expected)
    revoke_intake("a01_source_consent","a01_public_approval","a01_public_revocation","a01_source_approver","a01_revoke_public",a01[0],"dated_public_source_snapshot")
    revoke_intake("a02_source_consent","a02_source_approval","a02_source_revocation","a02_aggregate_approver","a02_revoke_source",a02[0],"adult_audience_aggregate")
    revoke_intake("a14_history_consent","a14_history_approval","a14_history_revocation","a14_history_approver","a14_revoke_history",a14[0],"campaign_receipts")
    with db("a13_consent_approver") as c:
        check("actual_a13_provider_consent_revoked",c.execute("SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,%s)",(k.tenant,k.subject,a13[0],a13[1])).fetchone()==(True,))
    check("a13_provider_consent_revocation_denies",proof()==[])
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("DELETE FROM snapshot_v1.a13_consent_revocation WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s",(k.tenant,k.subject,a13[0],a13[1]))
    check("a13_provider_consent_fixture_restored",proof()==expected)
    with admin() as c:
        version=c.execute("SELECT brand_version FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=%s AND subject=%s AND job_id=%s",(k.tenant,k.subject,k.job_id)).fetchone()[0]
    aid=secrets.token_bytes(32)
    with db("profile_approver") as c:
        check("actual_profile_revocation_approved",c.execute("SELECT profile_v1.approve_revoke(%s,%s,'brand',%s,300)",(session_digest,aid,version)).fetchone()==(True,))
    with db("profile_writer") as c:
        check("actual_profile_revoked",c.execute("SELECT status FROM profile_v1.revoke_profile(%s,%s,'brand',%s)",(session_digest,aid,version)).fetchone()==(200,))
    check("actual_profile_revocation_denies_full_parity",proof()==[])
    with admin() as c:
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*3).fetchone()==(0,0,0))
    print(json.dumps({"gm_full_source_parity_pg16":True,"checks":checks,"passed":len(checks),"canonical_sources_current_tested":True,"source_access_authorized":False,"storage_read_authorized":False,"external_provider_calls":0}))
