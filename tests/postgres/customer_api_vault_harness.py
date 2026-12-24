"""Disposable actual PG proof; run only after exact 015/016/017 manifest stack."""
from dataclasses import replace
from pathlib import Path
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor
import json,os,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.contracts.service import Context,Response
from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,VaultSessionBinding,ProviderMode,EncryptedSecret

def main():
    pg.ROLES.update({r:"fixture_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review","budget_runtime",
      "budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
      "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor",
      "role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review",
      "budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver",
      "production_provider_revoker","production_usage_reviewer","ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader",
      "browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(label,a,b):
        if a!=b:raise AssertionError(label)
        checks.append(label)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    with db("snapshot_owner") as conn:
        applied=migrate(conn,expected_database=pg.DB)["applied"]
        expect("exact_017_canonical_ready",applied[-1],"018_tenant_onboarding")
    pg.seed()
    session=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=pg.DB)
    def new_binding(tenant,label):
        token=session.issue(VerifiedIdentity(tenant,"Okur",True))
        if type(token) is not str:raise AssertionError("session fixture")
        sd=_digest(token);binding=sha256(label.encode()).digest()
        with db("browser_session_runtime") as conn:
            expect(label+"_bootstrap",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('bootstrap',%s,NULL,NULL)",(binding,)).fetchone(),(0,None))
            expect(label+"_begin",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('begin',%s,0,NULL)",(binding,)).fetchone(),(1,None))
            expect(label+"_commit",conn.execute("SELECT * FROM snapshot_v1.browser_session_apply('commit',%s,1,%s)",(binding,sd)).fetchone(),(1,sd))
        return VaultSessionBinding(binding,1,sd),token
    a,token=new_binding("Lale","lale-browser");b,other=new_binding("Çam","cam-browser")
    ctx=Context("Lale","Okur",True);other_ctx=Context("Çam","Okur",True)
    cipher=VaultCipher(lambda _:b"z"*32,"fixture-v1")
    repository=VaultAdminRepository(factory("vault_writer"),cipher,expected_database=pg.DB,
                                     mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
    key="sk-synthetic-vault-key-never-sent"
    rotate={"apiKey":key,"monthlyCapMinor":None}
    expect("no_explicit_admin_denied",repository.handle(ctx,"rotate",rotate,a),Response(403))
    with db("vault_admin_issuer") as conn:
        pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
    expect("cross_tenant_binding_denied",repository.handle(ctx,"rotate",rotate,b),Response(403))
    expect("other_tenant_no_admin_denied",repository.handle(other_ctx,"rotate",rotate,b),Response(403))
    expect("exact_admin_key_write_blank_cap",repository.handle(ctx,"rotate",rotate,a),Response(200,{"configured":True}))
    def stored():
        with pg.admin_connect(pg.DB) as conn:
            return conn.execute("SELECT key_ref,generation,encryption_key_version,nonce,ciphertext,active,monthly_cap_minor FROM snapshot_v1.customer_api_vault WHERE tenant_id='Lale'").fetchone()
    row=stored()
    expect("blank_cap_no_spend",row[-1],None)
    expect("encrypted_not_plaintext",key.encode() not in row[4],True)
    expect("cipher_correct_tenant",cipher.decrypt("Lale",EncryptedSecret(*row[:5])),key)
    expect("cap_denied_without_owner_server_measurement",repository.handle(ctx,"cap",{"monthlyCapMinor":100},a),Response(403))
    with pg.admin_connect(pg.DB) as conn:
        owner_month=conn.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    with db("owner_spend_approver") as conn:
        conn.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,3000,%s)",(owner_month,sha256(b"fixture verified server charge").hexdigest()))
        expect("owner_default_total_usd100",conn.execute("SELECT cap_minor FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=%s",(owner_month,)).fetchone(),(10000,))
    expect("cap_explicit_update",repository.handle(ctx,"cap",{"monthlyCapMinor":100},a),Response(200,{"configured":True}))
    with db("vault_admin_issuer") as conn:
        pg.bind(conn,"Çam");conn.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Çam','Okur',clock_timestamp()+interval '1 hour',true)")
    expect("combined_owner_cap_denies_other_tenant",repository.handle(other_ctx,"rotate",{"apiKey":key,"monthlyCapMinor":7000},b),Response(403))
    expect("remaining_owner_allocation_allows_other",repository.handle(other_ctx,"rotate",{"apiKey":key,"monthlyCapMinor":6900},b),Response(200,{"configured":True}))
    with db("owner_spend_approver") as conn:
        conn.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=11000 WHERE period_start=%s",(owner_month,))
    expect("explicit_owner_higher_cap_allows_revision",repository.handle(other_ctx,"cap",{"monthlyCapMinor":7900},b),Response(200,{"configured":True}))
    with db("owner_spend_approver") as conn:
        conn.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=10000 WHERE period_start=%s",(owner_month,))
    expect("owner_lower_cap_allows_tenant_reduce",repository.handle(other_ctx,"cap",{"monthlyCapMinor":6900},b),Response(200,{"configured":True}))
    expect("cap_persisted",stored()[-1],100)
    from internal.budget.authority import BudgetAuthority
    from internal.budget.postgres import Request
    with pg.admin_connect(pg.DB) as conn:
        month=conn.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        exists=conn.execute("SELECT EXISTS(SELECT 1 FROM snapshot_v1.budget WHERE tenant_id='Lale' AND kind='operating' AND currency='USD' AND period_start=%s)",(month,)).fetchone()[0]
    if not exists:
        with db("snapshot_seed") as conn:
            pg.bind(conn,"Lale");conn.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',100)",(month,))
    budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
    expect("fixture_hold_obligation",budget.reserve(ctx,Request("vault-hold","operating",month,"USD",10),enabled=True).reason,"reserved")
    expect("cap_cannot_drop_below_existing_hold",repository.handle(ctx,"cap",{"monthlyCapMinor":5},a),Response(403))
    expect("original_cap_preserved",stored()[-1],100)
    expect("rotate_replaces_ref",repository.handle(ctx,"rotate",{"apiKey":"sk-synthetic-second-never-sent","monthlyCapMinor":100},a),Response(200,{"configured":True}))
    row2=stored()
    expect("generation_increment",row2[1],row[1]+1)
    expect("old_ref_gone",row2[0]!=row[0],True)
    expect("fresh_nonce",row2[3]!=row[3],True)
    with db("vault_writer") as conn:
        pg.bind(conn,"Lale")
        try:conn.execute("SELECT * FROM snapshot_v1.customer_api_vault")
        except Exception as e:expect("writer_no_direct_read",e.sqlstate,"42501");conn.rollback()
        else:raise AssertionError("writer direct read")
    with db("role_attempt_runtime") as conn:
        pg.bind(conn,"Lale")
        conn.execute("SELECT set_config('smarton.attempt_worker','worker',true)")
        expect("no_attempt_no_secret_cipher",conn.execute("SELECT * FROM snapshot_v1.resolve_customer_key_cipher('Lale','Okur','not-job','worker',1,%s,%s)",(row2[0],"a"*64)).fetchall(),[])
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("browser_session_runtime") as blocker:
            expect("clear_pointer_lock",blocker.execute("SELECT * FROM snapshot_v1.browser_session_apply('clear',%s,%s,%s)",(a.binding_digest,a.generation,a.session_digest)).fetchone(),(2,None))
            pending=pool.submit(repository.handle,ctx,"revoke",{},a)
            deadline=time.monotonic()+2;waiting=False
            with pg.admin_connect(pg.DB) as conn:
                while time.monotonic()<deadline:
                    waiting=conn.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='vault_writer' AND wait_event_type='Lock')").fetchone()[0]
                    if waiting or pending.done():break
                    time.sleep(.025)
            expect("actual_stale_tab_lock_wait",waiting,True)
        expect("stale_pointer_cannot_revoke",pending.result(timeout=8),Response(403))
    expect("stale_write_preserves_current_cipher",stored(),row2)
    fresh,newtoken=new_binding("Lale","fresh-browser")
    expect("valid_revoke",repository.handle(ctx,"revoke",{},fresh),Response(200,{"configured":False}))
    revoked=stored()
    expect("revoked_cipher_cleared",revoked,(None,row2[1]+1,None,None,None,False,None))
    with db("vault_audit_reviewer") as conn:
        pg.bind(conn,"Lale")
        events=conn.execute("SELECT operation,generation FROM snapshot_v1.vault_admin_audit ORDER BY recorded_at").fetchall()
        expect("atomic_sanitized_operations",events,[("rotate",1),("cap",1),("rotate",2),("revoke",3)])
    with db("vault_admin_revoker") as conn:
        pg.bind(conn,"Lale");expect("admin_grant_revocation",conn.execute("UPDATE snapshot_v1.vault_admin_grant SET active=false WHERE subject='Okur'").rowcount,1)
    expect("revoked_admin_cannot_rotate",repository.handle(ctx,"rotate",rotate,fresh),Response(403))
    # No network/actual keys or provider charges in this fixture.
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":main()
