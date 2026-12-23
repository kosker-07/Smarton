"""Single forward migration authority for the reviewed snapshot_v1 model.

Only a trusted deployer using the dedicated, non-superuser owner connection
may call this. Never run on startup or adopt an existing untracked database.
The older smarton schema is fixture-only; competing schema fails closed.
"""
from hashlib import sha256
import json
from pathlib import Path
import re

class MigrationBlocked(RuntimeError):
    """Fixed reason codes only; no connection strings or SQL diagnostics."""

_PLAN = (
    ("002_snapshot_v1", "002_snapshot_v1_up.sql",
     "2117f9b46fb2041c5c8b9e77a45c098d16881f1eb6467a5a31e093c02b8acf16"),
    ("003_snapshot_revocation", "003_snapshot_revocation_up.sql",
     "76f7f2ca5cab3a4be02b78c0618ee989e67ad9840f33082d2d93b6741b3a6692"),
    ("004_snapshot_queue", "004_snapshot_queue_up.sql",
     "c49b2456de427ca61842fede15c2d0e7a494a4d94ce2f43786a30f46f5af8b06"),
    ("005_customer_session", "005_customer_session_up.sql",
     "48f00fc4d5523b964c1274593f4534a07d19f037a56dcc1d190425238a9abcc0"),
    ("006_connector_aggregate","006_connector_aggregate_up.sql",
     "76f421cf07ee1015fa951334fdfb341723bd94292f29644854125b90acc50a03"),
    ("007_budget_authority","007_budget_authority_up.sql",
     "9f7ec215b0bba71cce86715eaa7143ddbfe08ba3cb3dd233e95c072d46265a31"),
    ("008_oidc_challenge","008_oidc_challenge_up.sql",
     "38da361da84116a03f54b365f743334dc326381fb128172e55e4bb64254386df"),
    ("009_artifact_receipts","009_artifact_receipts_up.sql",
     "de55ecc76051fa56aa0cafc91d6680c3a7675cb3879c9b1d46c959ee6f45211b"),
    ("010_session_digest_revoke","010_session_digest_revoke_up.sql",
     "5018f8e3c2f61912ac836589d38fe1fb256d66e30f973195d9ba07605526b1ad"),
    ("011_recovery_quarantine","011_recovery_quarantine_up.sql",
     "61aca83eb02ec8552403160eb5135b636eefa7828ab80e333b1435cf4c7a1a6e"),
    ("012_role_attempt_authority","012_role_attempt_authority_up.sql",
     "873c1e63d1388d05a14cf01061123935d4ac5b6741e5d94a01b9682730230f17"),
    ("013_budget_read_authority","013_budget_read_authority_up.sql",
     "6b6d2719f1d76b1f4a724673e3dd5edb4b8360078b1a01e0c0f8fde828d6d96b"),
    ("014_production_provider_authority","014_production_provider_authority_up.sql",
     "2dd405aff6eceb5a677dee34a4e8b40664e7837a756b12937b4cd91d45ce5ac2"),
    ("015_ga4_observation","015_ga4_observation_up.sql",
     "c9757ac79a2df36dd349facd783b858a16ffddb37281909fe42ee104962ba215"),
    ("016_browser_session_generation","016_browser_session_generation_up.sql",
     "8abe3877031fc493cde9811c112b641eebd90dc6b60bfaf99daa8012828d8eee"),
    ("017_customer_api_vault","017_customer_api_vault_up.sql",
     "6b5566bc3b06b6f4744d10c67c072c3b01931c17c58211a31d01f45de799c436"),
    ("018_tenant_onboarding","018_tenant_onboarding_up.sql",
     "a18a4a12632e2264905c7285467b703e8658ba546a9dce6a8770d106c64bbea3"),
)
_REQUIRED={"tenant","membership","source","read_grant","snapshot","budget","reservation","outbox","queue_grant","queue_job","queue_event"}
_LOCK=7162857602340091

def _blocked(reason):
    raise MigrationBlocked(reason)

def _read_plan():
    result=[]
    for version,name,pin in _PLAN:
        path=Path(__file__).resolve().parent/name
        try:
            raw=path.read_bytes()
            if sha256(raw).hexdigest()!=pin:
                _blocked("migration_pin")
            sql=raw.decode("utf-8")
        except (OSError,UnicodeError):
            _blocked("migration_file")
        # Reviewed immutable files have one outer BEGIN/COMMIT. The driver
        # owns one atomic transaction for the full chain and migration ledger.
        if len(re.findall(r"^BEGIN;\s*$",sql,re.M))!=1 or len(re.findall(r"^COMMIT;\s*$",sql,re.M))!=1:
            _blocked("migration_wrapper")
        sql=re.sub(r"^BEGIN;[^\S\n]*\n","",sql,count=1,flags=re.M)
        sql=re.sub(r"^COMMIT;[^\S\n]*\n?\Z","",sql,count=1,flags=re.M)
        result.append((version,pin,sql))
    return result

def _exists(conn,schema):
    return conn.execute("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname=%s)",(schema,)).fetchone()[0]

def _runtime_roles(conn, version):
    expected=("budget_fixture","queue_reviewer","queue_runtime","snapshot_reader","snapshot_revoke","snapshot_seed")
    if version >= "005":
        expected=tuple(sorted(expected+("session_issuer","session_resolver","session_revoker")))
    if version >= "006":
        expected=tuple(sorted(expected+("connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review")))
    if version >= "007":
        expected=tuple(sorted(expected+("budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")))
    if version >= "008":
        expected=tuple(sorted(expected+("oidc_challenge_runtime",)))
    if version >= "009":
        expected=tuple(sorted(expected+("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review")))
    if version >= "011":
        expected=tuple(sorted(expected+("recovery_operator","recovery_auditor")))
    if version >= "012":
        expected=tuple(sorted(expected+("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review")))
    if version >= "013":
        expected=tuple(sorted(expected+("budget_report_reader","budget_read_fixture_seed","budget_read_revoker")))
    if version >= "014":
        expected=tuple(sorted(expected+("production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")))
    if version >= "015":
        expected=tuple(sorted(expected+("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader")))
    if version >= "016":
        expected=tuple(sorted(expected+("browser_session_runtime",)))
    if version >= "017":
        expected=tuple(sorted(expected+("vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver")))
    if version >= "018":
        expected=tuple(sorted(expected+("tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")))
    rows=conn.execute("""SELECT r.rolname,r.rolcanlogin,r.rolsuper,r.rolbypassrls,r.rolcreaterole,
           r.rolcreatedb,r.rolinherit,r.rolreplication,
           NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
         FROM pg_catalog.pg_roles r WHERE r.rolname=ANY(%s) ORDER BY r.rolname""",(list(expected),)).fetchall()
    if rows != [(name,True,False,False,False,False,False,False,True) for name in expected]:
        _blocked("runtime_role_drift")

def _catalog_fingerprint(conn, version=None):
    # Snapshot deterministic reviewed metadata only; never business rows.
    queries=(
        """SELECT n.nspname,pg_get_userbyid(n.nspowner),n.nspacl::text FROM pg_catalog.pg_namespace n
             WHERE n.nspname='snapshot_v1'""",
        """SELECT c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relrowsecurity,
                  c.relforcerowsecurity,c.relacl::text
             FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','S','f')
             ORDER BY c.relname""",
        """SELECT c.relname,a.attnum,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),
                  a.attnotnull,a.attidentity,a.attgenerated,a.attacl::text,
                  pg_get_expr(d.adbin,d.adrelid)
             FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
             LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
             WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f')
                AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum""",
        """SELECT co.conname,co.contype,co.convalidated,pg_get_constraintdef(co.oid,true)
             FROM pg_catalog.pg_constraint co JOIN pg_catalog.pg_namespace n ON n.oid=co.connamespace
             WHERE n.nspname='snapshot_v1' ORDER BY co.conname,pg_get_constraintdef(co.oid,true)""",
        """SELECT c.relname,i.indisunique,i.indisvalid,pg_get_indexdef(i.indexrelid)
             FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
             JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname='snapshot_v1' ORDER BY c.relname,pg_get_indexdef(i.indexrelid)""",
        """SELECT c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid,true)
             FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
             JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname='snapshot_v1' AND NOT t.tgisinternal ORDER BY c.relname,t.tgname""",
        """SELECT tablename,policyname,permissive,roles::text,cmd,qual,with_check
             FROM pg_catalog.pg_policies WHERE schemaname='snapshot_v1'
             ORDER BY tablename,policyname""",
    )
    if version is not None and version >= "005":
        queries += ("""SELECT p.proname,pg_get_function_identity_arguments(p.oid),
             pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile,p.proconfig::text,p.proacl::text,
             pg_get_functiondef(p.oid) FROM pg_catalog.pg_proc p
             JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
             WHERE n.nspname='snapshot_v1' ORDER BY p.proname,pg_get_function_identity_arguments(p.oid)""",)
    metadata=[conn.execute(q).fetchall() for q in queries]
    return sha256(json.dumps(metadata,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def _verify_schema(conn, version):
    required_tables=_REQUIRED | ({"customer_session"} if version >= "005" else set())
    if version >= "006":
        required_tables |= {"connector_grant","connector_aggregate","connector_audit"}
    if version >= "007":
        required_tables |= {"budget_receipt","budget_audit"}
    if version >= "008":
        required_tables |= {"oidc_challenge"}
    if version >= "009":
        required_tables |= {"artifact_receipt","artifact_audit"}
    if version >= "011":
        required_tables |= {"recovery_control"}
    if version >= "012":
        required_tables |= {"role_attempt_grant","role_attempt","role_attempt_audit"}
    if version >= "013":
        required_tables |= {"budget_read_grant"}
    if version >= "014":
        required_tables |= {"production_provider_approval","production_dispatch","production_usage_receipt"}
    if version >= "015":
        required_tables |= {"ga4_live_binding","ga4_live_observation","ga4_live_ok"}
    if version >= "016":
        required_tables |= {"browser_session_binding"}
    if version >= "017":
        required_tables |= {"vault_admin_grant","customer_api_vault","vault_admin_audit","owner_monthly_spend_policy","tenant_model_allocation"}
    if version >= "018":
        required_tables |= {"tenant_onboarding_approval","tenant_onboarding_audit"}
    rows=conn.execute("""SELECT c.relname,c.relrowsecurity,c.relforcerowsecurity
       FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='snapshot_v1' AND c.relkind='r'""").fetchall()
    flags={name:(rls,force) for name,rls,force in rows}
    if set(flags)!=required_tables|{"schema_migrations"} or any(flags[name]!=(True,True) for name in required_tables):
        _blocked("schema_drift")
    policies=conn.execute("""SELECT tablename,policyname FROM pg_catalog.pg_policies
      WHERE schemaname='snapshot_v1'""").fetchall()
    required={(table,"tenant_boundary") for table in required_tables}
    required.update({("membership","revoke_membership_read"),("membership","revoke_membership_write"),
                     ("read_grant","revoke_grant_read"),("read_grant","revoke_grant_write"),
                     ("membership","queue_membership_read"),("queue_grant","queue_grant_revoke_guard")})
    if version >= "005":
        required.update({("membership","session_member_read"),("queue_grant","session_grant_read"),
                         ("customer_session","session_insert_guard"),("customer_session","session_revoke_guard"),
                         ("customer_session","session_delete_guard")})
    if version >= "006":
        required.update({("connector_grant","connector_grant_insert"),("connector_grant","connector_grant_revoke"),
                         ("membership","connector_membership_read"),("connector_aggregate","connector_aggregate_grant")})
    if version >= "007":
        required.add(("membership","budget_member_read"))
    if version >= "009":
        required.update({("membership","artifact_member_read"),("membership","artifact_member_lock"),
                         ("queue_job","artifact_job_read"),("queue_job","artifact_job_lock"),
                         ("queue_grant","artifact_grant_read"),("queue_grant","artifact_grant_lock")})
    if version >= "011":
        required.update({("customer_session","recovery_session_read_gate"),
                         ("customer_session","recovery_session_issue_gate"),
                         ("oidc_challenge","recovery_challenge_gate"),
                         ("queue_job","recovery_queue_insert_gate"),("queue_job","recovery_queue_update_gate"),
                         ("queue_event","recovery_queue_event_gate")})
    if version >= "012":
        required.update({("role_attempt_grant","attempt_scope_insert"),("role_attempt_grant","attempt_scope_revoke"),
          ("membership","attempt_member_read"),("membership","attempt_member_lock"),("queue_job","attempt_job_read"),("queue_job","attempt_job_lock"),
          ("queue_grant","attempt_grant_read"),("queue_grant","attempt_grant_lock"),("role_attempt","attempt_budget_reconcile_read")})
    if version >= "013":
        required.update({("budget_read_grant","budget_read_insert"),("budget_read_grant","budget_read_revoke"),
                         ("membership","budget_read_member"),("membership","budget_read_member_lock")})
    if version >= "014":
        required.update({("role_attempt_grant","production_grant_insert"),("production_provider_approval","production_approval_insert"),("production_provider_approval","production_approval_revoke")})
    if version >= "015":
        for table in ("ga4_live_binding","ga4_live_observation","ga4_live_ok"):
            required.remove((table,"tenant_boundary"))
            required.add((table,"ga4_owner_boundary"))
        required.update({("ga4_live_binding","ga4_approver_insert"),("ga4_live_binding","ga4_approver_read"),
            ("ga4_live_binding","ga4_approver_revoke"),("ga4_live_binding","ga4_binding_lock"),
            ("connector_grant","ga4_grant_owner_read"),("connector_grant","ga4_grant_owner_lock"),
            ("membership","ga4_member_read"),("membership","ga4_member_lock"),
            ("queue_job","ga4_job_read"),("queue_job","ga4_job_lock"),
            ("queue_grant","ga4_queue_grant_read"),("queue_grant","ga4_queue_grant_lock")})
    if version >= "017":
        required.update({("vault_admin_grant","vault_grant_insert"),("vault_admin_grant","vault_grant_revoke"),
                         ("browser_session_binding","vault_binding_read"),("browser_session_binding","vault_binding_lock"),
                         ("customer_session","vault_session_read"),("customer_session","vault_session_lock"),
                         ("membership","vault_admin_member"),("membership","vault_admin_member_lock")})
    if version >= "018":
        required.update({("tenant_onboarding_approval","tenant_onboarding_revoke_once"),
                         ("tenant","onboarding_tenant_read"),("tenant","onboarding_tenant_insert"),
                         ("membership","onboarding_member_insert")})
    if set(policies)!=required:
        _blocked("policy_drift")

def migrate(conn, *, expected_database):
    """Apply only pinned forward migrations atomically; do not drop data.

    Existing untracked/legacy schema or mismatched ledger requires a separately
    reviewed migration/import plan, never reset. Caller must provide backups,
    approved owner role, deployment release authority and actual DB identity.
    The connection remains caller-owned; no passwords/env/remote provisioning.
    """
    if (type(expected_database) is not str or not expected_database or
            len(expected_database)>63 or "\x00" in expected_database):
        _blocked("database")
    plan=_read_plan()
    try:
        if conn.autocommit is not False or conn.info.transaction_status.name!="IDLE":
            _blocked("not_idle")
        with conn.transaction():
            identity=conn.execute("""SELECT current_database(),current_user,session_user,
                 r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolinherit,r.rolreplication,
                 NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
               FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
            if identity!=(expected_database,"snapshot_owner","snapshot_owner",False,False,False,False,False,False,True):
                _blocked("database_or_role")
            if conn.execute("SELECT pg_catalog.pg_my_temp_schema() = 0").fetchone()!=(True,):
                _blocked("session_temp_schema")
            conn.execute("SET LOCAL search_path = pg_catalog, snapshot_v1")
            conn.execute("SET LOCAL lock_timeout = '5s'")
            conn.execute("SET LOCAL statement_timeout = '30s'")
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(_LOCK,))
            _runtime_roles(conn, plan[-1][0])
            if _exists(conn,"smarton"):
                _blocked("competing_schema")
            previous=[]
            if _exists(conn,"snapshot_v1"):
                if conn.execute("SELECT to_regclass('snapshot_v1.schema_migrations')").fetchone()[0] is None:
                    _blocked("untracked_schema")
                previous=conn.execute("SELECT version,sha256 FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
                if not previous:
                    _blocked("untracked_schema")
            expected=[(v,pin) for v,pin,_ in plan]
            if previous!=expected[:len(previous)]:
                _blocked("migration_history")
            if previous:
                if len(previous)==len(plan):
                    _verify_schema(conn, plan[-1][0])
                stored=conn.execute("SELECT catalog_sha256 FROM snapshot_v1.schema_migrations WHERE version=%s",(previous[-1][0],)).fetchone()
                if stored!=(_catalog_fingerprint(conn,previous[-1][0]),):
                    _blocked("catalog_fingerprint")
            applied=[]
            for version,pin,sql in plan[len(previous):]:
                conn.execute(sql,prepare=False)
                if not previous and not applied:
                    conn.execute("""CREATE TABLE snapshot_v1.schema_migrations (
                        version text PRIMARY KEY, sha256 text NOT NULL, catalog_sha256 text NOT NULL,
                        applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
                    conn.execute("REVOKE ALL ON snapshot_v1.schema_migrations FROM PUBLIC")
                conn.execute("INSERT INTO snapshot_v1.schema_migrations (version,sha256,catalog_sha256) VALUES (%s,%s,%s)",(version,pin,_catalog_fingerprint(conn,version)))
                applied.append(version)
            _verify_schema(conn, plan[-1][0])
        # Exiting context committed. Never report applied if commit failed.
        return {"current":[version for version,_,_ in plan],"applied":applied}
    except MigrationBlocked:
        raise
    except Exception:
        _blocked("migration_transaction")
