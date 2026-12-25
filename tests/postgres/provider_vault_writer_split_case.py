"""Actual disposable combined PG16 provider-specific writer boundary.
No provider request, real key, live role, customer data or deploy.
"""
import hashlib,json,os,secrets
from pathlib import Path
import psycopg
from psycopg import sql
import customer_strategy_product_schema_case as schema
import customer_strategy_vault_compatibility_case as compatibility
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations
from internal.contracts.service import Context
from internal.vault.customer_keys import VaultAdminRepository,VaultCipher,VaultSessionBinding,ProviderMode
from internal.vault.deepseek_keys import DeepSeekCipher

SPLIT=schema.ROOT/"internal/db/provider_vault_writer_split_v1.proposal.sql"
POLICY_SQL="""SELECT encode(sha256(convert_to(coalesce(jsonb_agg(jsonb_build_array(
 c.relname,p.polname,p.polcmd::text,p.polpermissive,
 ARRAY(SELECT pg_get_userbyid(x)::text FROM unnest(p.polroles) x ORDER BY pg_get_userbyid(x)),
 pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) ORDER BY c.relname,p.polname)::text,'') ,'UTF8')),'hex')
 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='snapshot_v1' AND p.polname LIKE 'provider_split_%'"""
T="strategy-fixture";S="synthetic-customer"
def main():
    if os.getenv("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes":raise AssertionError("disposable only")
    compatibility.main()
    checks=[]
    def check(name,got,want=True):
        if got!=want:raise AssertionError((name,got,want))
        checks.append(name)
    def connect(r,autocommit=False):return psycopg.connect(**schema.ADDR,user=r,dbname=schema.DB,autocommit=autocommit)
    def factory(r):return lambda:connect(r)
    raw=SPLIT.read_bytes()
    check("split_source_pin",hashlib.sha256(raw).hexdigest(), "6a378237b3a82e9115f40243caf7bcf8adb8792ec0e6a09345012a1c156908e3")
    with connect(schema.ADMIN) as db:
        db.execute("CREATE ROLE deepseek_vault_writer LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL")
    # QA: bool_and(NULL) used to ignore one reset proconfig row. Prove
    # actual pre-install denial before the SQL is applied, then restore exact.
    sig="snapshot_v1.vault_generation(text,text)"
    with connect("snapshot_owner") as db:
        db.execute("ALTER FUNCTION "+sig+" RESET ALL")
    try:
        with connect("snapshot_owner") as db:db.execute(raw.decode(),prepare=False)
    except psycopg.errors.RaiseException as exc:
        check("split_preinstall_null_proconfig_denied",exc.diag.message_primary,"provider vault split exact prior functions differ")
    else:raise AssertionError("nullable prior function config accepted")
    with connect("snapshot_owner") as db:
        db.execute("ALTER FUNCTION "+sig+" SET search_path TO pg_catalog,pg_temp")
    with connect(schema.ADMIN) as db:
        check("split_preinstall_no_partial_policy",db.execute("SELECT count(*) FROM pg_policy WHERE polname LIKE 'provider_split_%'").fetchone(),(0,))
    with connect("snapshot_owner") as db:db.execute(raw.decode(),prepare=False)
    with connect(schema.ADMIN) as db:
        db.execute("SET LOCAL search_path=pg_catalog")
        check("split_deepseek_role_dormant",db.execute("SELECT rolpassword IS NULL,NOT has_database_privilege(rolname,current_database(),'CONNECT') FROM pg_authid WHERE rolname='deepseek_vault_writer'").fetchone(),(True,True))
        check("split_exact_openai_four_functions",db.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege('vault_writer',p.oid,'EXECUTE') ORDER BY 1""").fetchall(),
          [(n,) for n in ("vault_admin_status","vault_admin_write","vault_enrollment_binding","vault_generation")])
        check("split_exact_deepseek_two_functions",db.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege('deepseek_vault_writer',p.oid,'EXECUTE') ORDER BY 1""").fetchall(),
          [("deepseek_admin_generation",),("deepseek_admin_write",)])
        check("split_shared_openai_budget_body_preserved",db.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.vault_admin_write(text,text,text,bigint,bigint,text,text,bytea,bytea,bigint,bytea)')").fetchone(),("18998c29e628f7ad1bce94a185a1b53513e3f72395d0a78cd31e67ae2429bfc7",))
        check("split_shared_deepseek_budget_body_preserved",db.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea)')").fetchone(),("3bfd18181b9effe3e86152283bbd7616ac3ee7de4beac0727b8f600afd8edd78",))
        check("split_exact_19_separate_policies",db.execute("SELECT count(*) FROM pg_policy WHERE polname LIKE 'provider_split_%'").fetchone(),(19,))
        policy_hash=db.execute(POLICY_SQL).fetchone()[0]
        # Only the fixture opens temporary test role connections; actual split
        # installer has no passwords, network or CONNECT changes.
        for r in ("vault_writer","deepseek_vault_writer","vault_admin_issuer","vault_admin_revoker","owner_spend_approver"):
            db.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(schema.DB),sql.Identifier(r)))
        db.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,'USD',7000)",(T,))
    session=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=schema.DB)
    browsers=BrowserGenerations(factory("browser_session_runtime"),expected_database=schema.DB)
    token=session.issue(VerifiedIdentity(T,S,True)); browser=browsers.bootstrap();p=browsers.begin(browser,0);p=browsers.commit(browser,p.generation,_digest(token))
    binding=VaultSessionBinding(_digest(browser),p.generation,p.session_digest)
    ctx=Context(T,S,True)
    with connect("vault_admin_issuer") as db:
        db.execute("SELECT set_config('smarton.tenant',%s,true)",(T,))
        db.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(T,S))
    with connect("owner_spend_approver") as db:
        db.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,3000,repeat('a',64))")
    oa=VaultAdminRepository(factory("vault_writer"),VaultCipher(lambda _:b'o'*32,"split-fixture"),expected_database=schema.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    ds_cipher=DeepSeekCipher(lambda _:b'd'*32,"split-ds-fixture")
    def ds(op,bind=binding,cap=None,t=T,s=S):
        with connect("deepseek_vault_writer") as db:
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            for k,v in (("smarton.tenant",t),("smarton.vault_subject",s),("smarton.vault_binding_digest",bind.binding_digest.hex()),("smarton.vault_session_digest",bind.session_digest.hex()),("smarton.vault_binding_generation",str(bind.generation))):
                db.execute("SELECT set_config(%s,%s,true)",(k,v))
            gen=db.execute("SELECT snapshot_v1.deepseek_admin_generation(%s,%s)",(t,s)).fetchone()[0]
            if gen is None:return False
            if op=="rotate":
                value=ds_cipher.encrypt(t,gen+1,"synthetic-deepseek-key-never-sent")
                values=(value.ref,value.version,value.nonce,value.ciphertext)
            else:values=(None,None,None,None)
            return db.execute("SELECT snapshot_v1.deepseek_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,op,gen,*values,cap,hashlib.sha256(b"fixture actor").digest())).fetchone()[0]
    check("split_openai_initial_status",oa.handle(ctx,"status",None,binding).status,200)
    check("split_deepseek_independent_grant_required",ds("rotate",cap=7000),False)
    check("split_openai_shared_cap_denies_over",oa.handle(ctx,"rotate",{"apiKey":"sk-synthetic-openai-key-never-sent","monthlyCapMinor":7001},binding).status,403)
    check("split_openai_rotate_7000",oa.handle(ctx,"rotate",{"apiKey":"sk-synthetic-openai-key-never-sent","monthlyCapMinor":7000},binding).status,200)
    with connect("vault_admin_issuer") as db:
        db.execute("SELECT set_config('smarton.tenant',%s,true)",(T,))
        db.execute("INSERT INTO snapshot_v1.deepseek_vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(T,S))
    check("split_deepseek_wrong_binding_denied",ds("rotate",VaultSessionBinding(b'x'*32,binding.generation,binding.session_digest),7000),False)
    check("split_deepseek_mismatch_cap_denied",ds("rotate",cap=7001),False)
    check("split_deepseek_same_cap_rotate",ds("rotate",cap=7000),True)
    check("split_openai_cannot_change_shared_cap",oa.handle(ctx,"cap",{"monthlyCapMinor":6999},binding).status,403)
    with connect(schema.ADMIN) as db:check("split_single_allocation_not_double",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(T,)).fetchone(),(7000,))
    check("split_openai_revoked_keeps_deepseek",oa.handle(ctx,"revoke",{},binding).status,200)
    with connect(schema.ADMIN) as db:check("split_deepseek_active_allocation_preserved",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(T,)).fetchone(),(7000,))
    check("split_deepseek_revoked",ds("revoke"),True)
    with connect(schema.ADMIN) as db:check("split_no_active_provider_allocation_zero",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(T,)).fetchone(),(0,))
    for role,stmt,args in (
        ("vault_writer","SELECT snapshot_v1.deepseek_admin_generation(%s,%s)",(T,S)),
        ("deepseek_vault_writer","SELECT snapshot_v1.vault_admin_status(%s,%s)",(T,S)),
        ("deepseek_vault_writer","SELECT snapshot_v1.vault_enrollment_binding(%s,%s,%s)",(T,S,binding.binding_digest)),
        ("vault_writer","SELECT ciphertext FROM snapshot_v1.deepseek_vault",()),
        ("deepseek_vault_writer","SELECT ciphertext FROM snapshot_v1.customer_api_vault",()),
    ):
        try:
            with connect(role) as db:db.execute(stmt,args)
        except psycopg.errors.InsufficientPrivilege:checks.append("split_denied_"+role+"_"+str(len(checks)))
        else:raise AssertionError("cross-provider access unexpectedly allowed")
    with connect(schema.ADMIN) as db:
        check("split_provider_audits_separate",db.execute("SELECT (SELECT count(*) FROM snapshot_v1.vault_admin_audit),(SELECT count(*) FROM snapshot_v1.deepseek_vault_audit)").fetchone(),(2,2))
        check("split_no_provider_dispatch",db.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
        for r in ("vault_writer","deepseek_vault_writer","vault_admin_issuer","vault_admin_revoker","owner_spend_approver"):db.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(schema.DB),sql.Identifier(r)))
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"policy_hash":policy_hash,"provider_calls":0,"external_calls":0,"production":False},sort_keys=True))
if __name__=="__main__":main()
