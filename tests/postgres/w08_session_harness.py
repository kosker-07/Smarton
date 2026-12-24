"""Real disposable DB upgrade + session/ACL checks. Never emits bearer tokens."""
import json, os, subprocess, sys, time
from hashlib import sha256
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,SessionUnavailable
from internal.contracts.service import Context,Service
from internal.contracts.http_boundary import HttpBoundary
from internal.auth.postgres import PostgresSnapshotReader
from internal.queue.postgres import PostgresQueue
from internal.db.migration_authority import migrate,MigrationBlocked

def main():
    pg.ROLES.update(queue_runtime="synthetic_queue_runtime",queue_reviewer="synthetic_queue_reviewer",
                    session_issuer="synthetic_session_issuer",session_resolver="synthetic_session_resolver",
                    session_revoker="synthetic_session_revoker")
    pg.ROLES.update(connector_reader="fixture_connector_reader",connector_seed="fixture_connector_seed",
                    connector_revoker="fixture_connector_revoker",connector_audit="fixture_connector_audit",
                    connector_audit_review="fixture_connector_audit_review")
    pg.ROLES.update({r:"synthetic_"+r for r in ("budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")})
    pg.ROLES.update(oidc_challenge_runtime="synthetic_oidc_challenge_runtime")
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b: raise AssertionError(name)
        checks.append(name)
    def connect(role):
        return pg.connect(role,pg.ROLES[role])
    def owner(): return connect("snapshot_owner")
    def denied(name,role,sql,args=()):
        with connect(role) as conn:
            try: conn.execute(sql,args)
            except Exception as e:
                expect(name,e.sqlstate,"42501");conn.rollback()
            else: raise AssertionError(name)

    old=subprocess.check_output(["git","show","92f6b8492c8b12e33b2d7583621b9bfaff2a89ea:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("old_pin",sha256(old).hexdigest(),"b40b0e2faabac06ba0018b92ecde19a33a7273d2ec59a3b0fd05d7e79dad1c85")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_004"}
    exec(compile(old,"historical_004","exec"),ns)
    with owner() as conn:
        expect("old_epoch",ns["migrate"](conn,expected_database=pg.DB)["applied"],
               ["002_snapshot_v1","003_snapshot_revocation","004_snapshot_queue"])
        old_rows=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    for t in ("Lale","Çam"):
        with connect("snapshot_seed") as conn:
            pg.bind(conn,t)
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    with owner() as conn:
        expect("upgrade_only_005",migrate(conn,expected_database=pg.DB)["applied"],["005_customer_session","006_connector_aggregate","007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("old_ledger_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:3],old_rows)
    with owner() as conn:
        expect("idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    a=PostgresSessionAuthority(lambda:connect("session_resolver"),lambda:connect("session_issuer"),
                              lambda:connect("session_revoker"),expected_database=pg.DB)
    l=VerifiedIdentity("Lale","Okur",True);c=VerifiedIdentity("Çam","Okur",True)
    expect("mfa_required",a.issue(VerifiedIdentity("Lale","Okur",False)),None)
    expect("ttl_rejected",a.issue(l,901),None)
    expect("missing_member",a.issue(VerifiedIdentity("Lale","Missing",True)),None)
    lt=a.issue(l);ct=a.issue(c)
    expect("token_length",len(lt),43);expect("token_distinct",lt!=ct,True)
    expect("tenant_lale",a.verify(lt),Context("Lale","Okur",True,True))
    expect("tenant_cam",a.verify(ct),Context("Çam","Okur",True,True))
    reader=PostgresSnapshotReader(lambda:connect("snapshot_reader"),clock=lambda:1000)
    q=PostgresQueue(lambda:connect("queue_runtime"),lambda:connect("queue_reviewer"))
    boundary=HttpBoundary(Service.from_reader(reader,submit=q.submit,queue_ready=q.ready),a.verify,"https://panel.example.invalid")
    def http(token):
        status=[]
        env={"REQUEST_METHOD":"GET","PATH_INFO":"/v1/snapshots/özet/versions/1".encode().decode("latin1"),
             "HTTP_AUTHORIZATION":"Bearer "+token,"QUERY_STRING":""}
        payload=boundary(env,lambda code,headers:status.append(code))
        return int(status[0].split()[0]),json.loads(b"".join(payload))
    expect("http_lale",http(lt),(200,{"name":"özet","version":1,"total":12}))
    expect("http_cam",http(ct),(200,{"name":"özet","version":1,"total":37}))
    # Direct resolver invocation with hostile caller settings still uses only
    # the argument digest. The original GUCs survive success/no-result.
    ld=sha256(lt.encode()).digest();cd=sha256(ct.encode()).digest()
    with connect("session_resolver") as conn:
        pg.bind(conn,"Çam")
        conn.execute("SELECT set_config('smarton.session_digest',%s,true)",(cd.hex(),))
        expect("resolver_digest_only",conn.execute("SELECT * FROM snapshot_v1.resolve_customer_session(%s)",(ld,)).fetchall(),
               [("Lale","Okur",True,True)])
        expect("resolver_restore",conn.execute("SELECT current_setting('smarton.tenant'),current_setting('smarton.session_digest')").fetchone(),("Çam",cd.hex()))
        expect("resolver_missing",conn.execute("SELECT * FROM snapshot_v1.resolve_customer_session(%s)",(b"0"*32,)).fetchall(),[])
        expect("resolver_missing_restore",conn.execute("SELECT current_setting('smarton.session_digest')").fetchone(),(cd.hex(),))
    for role,stmt in (
        ("session_issuer","SELECT snapshot_v1.issue_customer_session(%s,'Çam','Okur',true,60)"),
        ("session_revoker","SELECT snapshot_v1.revoke_customer_session(%s,'Çam','Okur')")):
        with connect(role) as conn:
            pg.bind(conn,"Lale")
            conn.execute("SELECT set_config('smarton.session_digest',%s,true)",(cd.hex(),))
            expect(role+"_cross_tenant_contamination",conn.execute(stmt,(cd,)).fetchone(),(False,))
    expect("unknown",a.verify("a"*43),None)
    expect("invalid",a.verify("bad"),None)
    # Database persists only exact digest with DB timestamps and valid MFA.
    with owner() as conn:
        pg.bind(conn,"Lale")
        expect("digest_only",conn.execute("SELECT token_digest,expires_at-issued_at,mfa FROM snapshot_v1.customer_session").fetchall(),
               [(sha256(lt.encode()).digest(),__import__("datetime").timedelta(seconds=900),True)])
    expect("cross_tenant_revoke",a.revoke(c,lt),False)
    expect("correct_tenant_revoke",a.revoke(l,lt),True)
    expect("revoked",a.verify(lt),None)
    expect("http_revoked",http(lt),(401,{}))
    expect("irreversible_revoke",a.revoke(l,lt),False)
    exp=a.issue(l,1);time.sleep(1.1);expect("expired",a.verify(exp),None)
    with connect("snapshot_revoke") as conn:
        pg.bind(conn,"Çam")
        conn.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Okur'")
    expect("grant_loss",a.verify(ct),Context("Çam","Okur",True,False))
    with connect("snapshot_revoke") as conn:
        pg.bind(conn,"Çam")
        conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='Okur'")
    expect("membership_loss",a.verify(ct),None)
    for role in ("session_resolver","session_issuer","session_revoker"):
        denied(role+"_raw_select",role,"SELECT * FROM snapshot_v1.customer_session")
        denied(role+"_raw_insert",role,"INSERT INTO snapshot_v1.customer_session DEFAULT VALUES")
        denied(role+"_raw_update",role,"UPDATE snapshot_v1.customer_session SET revoked_at=NULL")
        denied(role+"_raw_delete",role,"DELETE FROM snapshot_v1.customer_session")
    funcs=("resolve_customer_session(bytea)","issue_customer_session(bytea,text,text,boolean,integer)",
           "revoke_customer_session(bytea,text,text)")
    statements=("SELECT * FROM snapshot_v1.resolve_customer_session(%s)",
                "SELECT snapshot_v1.issue_customer_session(%s,'Lale','Okur',true,1)",
                "SELECT snapshot_v1.revoke_customer_session(%s,'Lale','Okur')")
    for role,i in (("session_resolver",0),("session_issuer",1),("session_revoker",2),("snapshot_reader",-1)):
        for j,stmt in enumerate(statements):
            if i!=j: denied(role+"_cross_execute_"+str(j),role,stmt,(b"0"*32,))
    with owner() as conn:
        for role,i in (("session_resolver",0),("session_issuer",1),("session_revoker",2),("snapshot_reader",-1)):
            for j,f in enumerate(funcs):
                expect(role+"_function_"+str(j),conn.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')",
                        (role,"snapshot_v1."+f)).fetchone()[0],i==j)
        expect("all_force_rls",conn.execute("SELECT relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid='snapshot_v1.customer_session'::regclass").fetchone(),(True,True))
        conn.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_customer_session(bytea) TO PUBLIC")
    with owner() as conn:
        try: migrate(conn,expected_database=pg.DB)
        except MigrationBlocked as e: expect("function_drift",str(e),"catalog_fingerprint")
        else: raise AssertionError("function_drift")
    with owner() as conn:
        conn.execute("REVOKE EXECUTE ON FUNCTION snapshot_v1.resolve_customer_session(bytea) FROM PUBLIC")
    with owner() as conn:
        expect("final_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    bad=PostgresSessionAuthority(lambda:connect("session_issuer"),lambda:connect("session_issuer"),
                                lambda:connect("session_revoker"),expected_database=pg.DB)
    try: bad.verify("a"*43)
    except SessionUnavailable: checks.append("wrong_login_denied")
    else: raise AssertionError("wrong_login_denied")
    def rejected(fn,name):
        authority=PostgresSessionAuthority(fn,lambda:connect("session_issuer"),
            lambda:connect("session_revoker"),expected_database=pg.DB)
        try: authority.verify("a"*43)
        except SessionUnavailable: checks.append(name)
        else: raise AssertionError(name)
    def dirty():
        conn=connect("session_resolver")
        conn.execute("SELECT 1")
        return conn
    rejected(dirty,"active_transaction_denied")
    def temp():
        conn=connect("session_resolver")
        conn.execute("CREATE TEMP TABLE fixture_shadow(x int)")
        conn.commit()
        return conn
    rejected(temp,"temp_schema_denied")
    def contaminated():
        conn=connect("session_resolver")
        conn.execute("SELECT set_config('smarton.tenant','Lale',false)")
        conn.commit()
        return conn
    rejected(contaminated,"tenant_guc_denied")
    def autocommit():
        return pg.connect("session_resolver",pg.ROLES["session_resolver"],autocommit=True)
    rejected(autocommit,"autocommit_denied")
    def default_read_only():
        conn=connect("session_resolver")
        conn.read_only=True
        return conn
    read_only=PostgresSessionAuthority(default_read_only,lambda:connect("session_issuer"),
          lambda:connect("session_revoker"),expected_database=pg.DB)
    expect("read_only_default_overridden",read_only.verify("a"*43),None)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks},sort_keys=True))

if __name__=="__main__":main()
