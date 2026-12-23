"""Real disposable PostgreSQL authorization/aggregate/audit checks."""
import json,sys,time
from datetime import datetime,timezone
from pathlib import Path
from hashlib import sha256
import subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.contracts.service import Context
from internal.connectors.postgres import PostgresReadBroker
from internal.connectors.read_broker import Decision
from internal.db.migration_authority import migrate

def main():
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
        "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")})
    pg.ROLES.update(oidc_challenge_runtime="synthetic_oidc_challenge_runtime")
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def bind(conn,tenant,subject="Okur"):
        pg.bind(conn,tenant)
        conn.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    def factory(role):return lambda:db(role)
    old=subprocess.check_output(["git","show","6650b5ca1642d3ddfccf3bbaeb4aaa0803472a2c:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_005_pin",sha256(old).hexdigest(),"3a77dafd052c71abe7ef612e2fcb77ef695339e30fa18fb333ad25c69587d704")
    namespace={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_005"}
    exec(compile(old,"historical_005","exec"),namespace)
    with db("snapshot_owner") as conn:
        expect("fresh_005",len(namespace["migrate"](conn,expected_database=pg.DB)["applied"]),4)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    with db("snapshot_owner") as conn:
        expect("upgrade_only_006",migrate(conn,expected_database=pg.DB)["applied"],["006_connector_aggregate","007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_005_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:4],ledger)
    with db("snapshot_owner") as conn:
        expect("idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    now=int(time.time())
    day=datetime.fromtimestamp(now,timezone.utc).date()
    def grant(tenant,account,expiry,generation=1,scope="property:read:sessions",source="ga4_firebase"):
        with db("connector_seed") as conn:
            bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,'Okur',%s,%s,%s,%s,%s)",
                         (tenant,source,account,scope,generation,expiry))
    def aggregate(tenant,account,total):
        with db("connector_seed") as conn:
            bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.connector_aggregate VALUES(%s,'ga4_firebase',%s,'sessions',%s,%s,%s)",(tenant,account,day,now,total))
    def revoke(tenant,account,generation=1):
        with db("connector_revoker") as conn:
            bind(conn,tenant)
            return conn.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account=%s AND generation=%s",(account,generation)).rowcount
    for t,total in (("Lale",12),("Çam",34)):
        grant(t,"shared",now+3600);aggregate(t,"shared",total)
    grant("Lale","expired",now-1);aggregate("Lale","expired",8)
    aggregate("Lale","blocked",19)
    broker=PostgresReadBroker(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB)
    l=Context("Lale","Okur",True,False);c=Context("Çam","Okur",True,False)
    def request(account="shared",source="ga4_firebase",metric="sessions"):
        return {"action":"read_authorized_aggregate","source":source,"account":account,"metric":metric}
    expect("valid_grant",broker.handle(l,request()).data["sessions"],12)
    expect("cross_tenant_same_account",broker.handle(c,request()).data["sessions"],34)
    expect("unknown_account",broker.handle(l,request("blocked")).decision,Decision.NO_GRANT)
    expect("wrong_metric",broker.handle(l,request(metric="email")).decision,Decision.INVALID_REQUEST)
    expect("changed_source",broker.handle(l,request(source="meta_instagram",metric="reach")).decision,Decision.NO_GRANT)
    expect("expired",broker.handle(l,request("expired")).decision,Decision.RECONNECT_REQUIRED)
    expect("revocation",revoke("Lale","shared"),1)
    expect("revoked",broker.handle(l,request()).decision,Decision.RECONNECT_REQUIRED)
    expect("other_tenant_unaffected",broker.handle(c,request()).data["sessions"],34)
    grant("Lale","shared",now+3600,2)
    class ChangeDuringRead(PostgresReadBroker):
        def _aggregate(self,*args):
            row=super()._aggregate(*args)
            grant("Lale","shared",now+3600,3)
            return row
    changed=ChangeDuringRead(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB)
    expect("generation_changed_during_actual_read",changed.handle(l,request()).decision,Decision.RECONNECT_REQUIRED)
    class RevokeDuringRead(PostgresReadBroker):
        def _aggregate(self,*args):
            row=super()._aggregate(*args)
            revoke("Lale","shared",3)
            return row
    revoked=RevokeDuringRead(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB)
    expect("revoked_during_actual_read",revoked.handle(l,request()).decision,Decision.RECONNECT_REQUIRED)
    # Freeze the host clock before expiry while the database clock advances.
    # The aggregate's timestamp is <= the frozen host clock, so freshness
    # cannot mask a stale-grant disclosure bug.
    with db("connector_reader") as conn:
        expires=conn.execute("SELECT floor(extract(epoch FROM statement_timestamp()))::bigint+5").fetchone()[0]
    grant("Lale","expires_during_read",expires)
    aggregate("Lale","expires_during_read",7)
    class ExpireDuringRead(PostgresReadBroker):
        read_observed=False
        def _aggregate(self,*args):
            row=super()._aggregate(*args)
            if row is None:raise AssertionError("aggregate must be observed before expiry")
            self.read_observed=True
            with db("connector_reader") as conn:
                conn.execute("SELECT pg_sleep(greatest(0.0,%s-extract(epoch from clock_timestamp()))::double precision+0.1)",(expires,))
            return row
    expired=ExpireDuringRead(factory("connector_reader"),factory("connector_audit"),expected_database=pg.DB,clock=lambda:now)
    expect("database_expiry_with_lagged_host",expired.handle(l,request("expires_during_read")).decision,Decision.RECONNECT_REQUIRED)
    expect("aggregate_read_before_expiry",expired.read_observed,True)
    with db("connector_audit_review") as conn:
        bind(conn,"Lale")
        rows=conn.execute("SELECT decision FROM snapshot_v1.connector_audit").fetchall()
        expect("durable_audits",sorted(x[0] for x in rows),sorted(["OK","NO_GRANT","INVALID_REQUEST","NO_GRANT",
            "RECONNECT_REQUIRED","RECONNECT_REQUIRED","RECONNECT_REQUIRED","RECONNECT_REQUIRED","RECONNECT_REQUIRED"]))
    bad=PostgresReadBroker(factory("connector_reader"),factory("connector_reader"),expected_database=pg.DB)
    expect("audit_failure_denies",bad.handle(c,request()).decision,Decision.UNAVAILABLE)
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("REVOKE INSERT(tenant_id,subject,decision) ON snapshot_v1.connector_audit FROM connector_audit")
    try:
        expect("actual_audit_insert_denial",broker.handle(c,request()).decision,Decision.UNAVAILABLE)
    finally:
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("GRANT INSERT(tenant_id,subject,decision) ON snapshot_v1.connector_audit TO connector_audit")
    def denied(name,role,stmt,sqlstate="42501"):
        with db(role) as conn:
            bind(conn,"Lale")
            try:conn.execute(stmt)
            except Exception as e:
                expect(name,e.sqlstate,sqlstate);conn.rollback()
            else:raise AssertionError(name)
    denied("reader_mutation","connector_reader","UPDATE snapshot_v1.connector_grant SET active=false")
    denied("seed_cannot_read","connector_seed","SELECT * FROM snapshot_v1.connector_aggregate")
    denied("revoker_scope_change","connector_revoker","UPDATE snapshot_v1.connector_grant SET scope='x'")
    denied("revoker_cannot_reactivate","connector_revoker","UPDATE snapshot_v1.connector_grant SET active=true WHERE active",
           "42501")
    with db("connector_revoker") as conn:
        bind(conn,"Lale")
        expect("revoked_generation_cannot_reactivate",
               conn.execute("UPDATE snapshot_v1.connector_grant SET active=true WHERE account='shared' AND generation=3").rowcount,0)
    expect("after_reactivation_attempt_still_denied",broker.handle(l,request()).decision,Decision.RECONNECT_REQUIRED)
    denied("reader_member_role_not_granted","connector_reader","SELECT member_role FROM snapshot_v1.membership")
    denied("audit_cannot_read","connector_audit","SELECT * FROM snapshot_v1.connector_audit")
    denied("audit_cannot_mutate_timestamp","connector_audit","INSERT INTO snapshot_v1.connector_audit(tenant_id,subject,decision,recorded_at) VALUES('Lale','Okur','OK',now())")
    denied("raw_provider_field_absent","connector_seed","INSERT INTO snapshot_v1.connector_aggregate(raw_payload) VALUES('secret')","42703")
    denied("cross_tenant_seed","connector_seed","INSERT INTO snapshot_v1.connector_aggregate VALUES('Çam','ga4_firebase','attack','sessions',CURRENT_DATE,0,1)")
    denied("scope_invalid","connector_seed","INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES('Lale','Okur','ga4_firebase','bad','raw',1,2000000000)","23514")
    with db("connector_reader") as conn:
        bind(conn,"Lale")
        expect("rls_cross_tenant",conn.execute("SELECT * FROM snapshot_v1.connector_aggregate WHERE tenant_id='Çam'").fetchall(),[])
        expect("rls_latest_revoked",conn.execute("SELECT * FROM snapshot_v1.connector_aggregate WHERE account='shared'").fetchall(),[])
    with db("snapshot_revoke") as conn:
        pg.bind(conn,"Çam")
        conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='Okur'")
    expect("membership_revoked",broker.handle(c,request()).decision,Decision.NO_GRANT)
    print(json.dumps({"checks":len(checks),"passed":checks,"candidate":__import__("os").environ.get("PR_CANDIDATE")}))
if __name__=="__main__":main()
