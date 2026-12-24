"""Actual disposable PG authority proof; no provider or external identity calls."""
from hashlib import sha256
import json,os,sys,time
from unittest.mock import patch
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate,_PLAN,_runtime_roles,_catalog_fingerprint
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity
from internal.contracts.service import Context
from internal.recovery.quarantine import RecoveryQuarantine
sys.path.insert(0,str(pg.ROOT/"deploy/smarton"))
from onboard_customer import operation

PIN="a18a4a12632e2264905c7285467b703e8658ba546a9dce6a8770d106c64bbea3"
ROLES=("tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")

def main():
    # Refuse execution outside the disposable workflow's exact loopback PG.
    if pg.HOST!="127.0.0.1" or pg.ADMIN_USER!="smarton_ci" or pg.ADMIN_PASSWORD!="smarton_disposable_test_only":
        raise RuntimeError("disposable PG required")
    pg.DB="smarton"
    class Capture:
        def execute(self,q,a):self.names=a[0];return self
        def fetchall(self):return [(n,True,False,False,False,False,False,False,True) for n in self.names]
    capture=Capture();_runtime_roles(capture,_PLAN[-1][0])
    pg.ROLES.update({r:"synthetic_"+r for r in (*capture.names,*ROLES) if r not in pg.ROLES})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    # pg.connect default DB was bound at import; explicit target avoids inherited historical fixture DB.
    with db("snapshot_owner") as conn:
        if conn.execute("SELECT current_database()").fetchone()!=(pg.DB,):raise AssertionError("fixture_database_identity")
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def denied(name,fn):
        try:fn()
        except Exception:checks.append(name)
        else:raise AssertionError(name)
    def call(mode,values):
        role={"approve":ROLES[0],"apply":ROLES[2],"revoke":ROLES[1]}[mode]
        with db(role) as conn:operation(conn,mode,values)
        return True
    def value(label,tenant,subject):
        return tuple(sha256((x+label).encode()).digest() for x in ("approval","policy","binding"))+(tenant,subject)
    def audit():
        with db(ROLES[3]) as conn:
            return conn.execute("SELECT count(*) FROM snapshot_v1.tenant_onboarding_audit").fetchone()[0]
    with patch("internal.db.migration_authority._PLAN",_PLAN[:-1]):
        with db("snapshot_owner") as conn:
            migrate(conn,expected_database=pg.DB)
            previous=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    raw=(pg.ROOT/"internal/db/018_tenant_onboarding_up.sql").read_bytes()
    expect("exact_018_pin",sha256(raw).hexdigest(),PIN)
    with db("snapshot_owner") as conn:
        expect("canonical_018_upgrade",migrate(conn,expected_database=pg.DB)["applied"],["018_tenant_onboarding"])
        expect("prior_ledger_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:-1],previous)
    with db("snapshot_owner") as conn:
        expect("canonical_018_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    a=value("a","FixtureTenant","FixtureViewer")
    denied("missing_approval",lambda:call("apply",a))
    expect("approve",call("approve",a),True)
    denied("scope_mismatch",lambda:call("apply",a[:3]+("DifferentTenant",a[4])))
    denied("policy_mismatch",lambda:call("apply",(a[0],b"z"*32,*a[2:])))
    expect("apply",call("apply",a),True)
    expect("audit_once",audit(),1)
    denied("approval_replay",lambda:call("apply",a))
    with pg.admin_connect(pg.DB) as admin:
        expect("viewer_exact",admin.execute("SELECT member_role,active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=%s",a[3:]).fetchone(),("viewer",True))
        expect("no_queue_grant",admin.execute("SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id=%s",a[3:4]).fetchone(),(0,))
        expect("no_budget",admin.execute("SELECT count(*) FROM snapshot_v1.budget WHERE tenant_id=%s",a[3:4]).fetchone(),(0,))
    auth=PostgresSessionAuthority(lambda:db("session_resolver"),lambda:db("session_issuer"),
          lambda:db("session_revoker"),expected_database=pg.DB)
    token=auth.issue(VerifiedIdentity(*a[3:],True))
    expect("issued_viewer_session",isinstance(token,str),True)
    # Queue grant intentionally absent: session verifies identity but no queue readiness.
    c=auth.verify(token)
    expect("isolated_session_identity",None if c is None else (c.tenant,c.subject),a[3:])
    duplicate=value("duplicate",*a[3:])
    expect("duplicate_approval",call("approve",duplicate),True)
    denied("no_reactivate_or_overwrite",lambda:call("apply",duplicate))
    expect("duplicate_no_audit",audit(),1)
    revoke=value("revoke","FixtureTenant","OtherViewer")
    expect("approve_revocable",call("approve",revoke),True)
    expect("revoke_approval",call("revoke",revoke),True)
    denied("revoked_apply",lambda:call("apply",revoke))
    expired=value("expired","FixtureTenant","ExpiredViewer")
    with db(ROLES[0]) as conn:
        conn.execute("""INSERT INTO snapshot_v1.tenant_onboarding_approval
        (approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at)
        VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '1 second')""",expired)
    time.sleep(1.1)
    denied("expired_apply",lambda:call("apply",expired))
    race=value("race","FixtureTenant","RaceViewer")
    expect("approve_race",call("approve",race),True)
    def claim():
        try:return call("apply",race)
        except Exception:return False
    with ThreadPoolExecutor(2) as pool:
        expect("one_concurrent_apply",sorted(pool.map(lambda _:claim(),range(2))),[False,True])
    expect("race_audit",audit(),2)
    fail=value("rollback","RollbackTenant","RollbackViewer")
    expect("approve_rollback",call("approve",fail),True)
    with pg.admin_connect(pg.DB) as admin:
        admin.execute("""CREATE FUNCTION snapshot_v1.onboarding_fail_fixture() RETURNS trigger LANGUAGE plpgsql AS
                      $$ BEGIN RAISE EXCEPTION 'synthetic audit failure'; END; $$""")
        admin.execute("CREATE TRIGGER onboarding_fail_fixture BEFORE INSERT ON snapshot_v1.tenant_onboarding_audit FOR EACH ROW EXECUTE FUNCTION snapshot_v1.onboarding_fail_fixture()")
    denied("audit_failure_denied",lambda:call("apply",fail))
    with pg.admin_connect(pg.DB) as admin:
        expect("audit_failure_no_member",admin.execute("SELECT count(*) FROM snapshot_v1.membership WHERE tenant_id=%s",fail[3:4]).fetchone(),(0,))
        expect("approval_unconsumed",admin.execute("SELECT consumed_at IS NULL FROM snapshot_v1.tenant_onboarding_approval WHERE approval_digest=%s",fail[:1]).fetchone(),(True,))
        admin.execute("DROP TRIGGER onboarding_fail_fixture ON snapshot_v1.tenant_onboarding_audit")
        admin.execute("DROP FUNCTION snapshot_v1.onboarding_fail_fixture()")
    expect("recovery_after_real_audit_fix",call("apply",fail),True)
    denied("runtime_no_direct_audit",lambda:db(ROLES[2]).execute("SELECT * FROM snapshot_v1.tenant_onboarding_audit"))
    denied("browser_no_onboarding",lambda:db("browser_session_runtime").execute("SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,%s,%s)",a))
    held=value("held","FixtureTenant","HeldViewer")
    expect("approve_held",call("approve",held),True)
    expect("quarantine",RecoveryQuarantine(lambda:db("recovery_operator"),expected_database=pg.DB).quarantine(),True)
    denied("quarantine_blocks_onboarding",lambda:call("apply",held))
    expect("audit_total",audit(),3)
    print(json.dumps({"candidate":os.getenv("PR_CANDIDATE"),"checks":checks,"passed":len(checks),"failed":[]}))

if __name__=="__main__":main()
