"""Disposable PostgreSQL 16 checks for the reviewed W07 snapshot migration.

All identities, passwords, tenants and amounts below are synthetic test fixtures.
No production data, provider or customer connection is used. The SQL revisions
are pinned by the workflow checkout and the source header in internal/db/.
"""
from pathlib import Path
import json
import os
import subprocess
import sys

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
UP = ROOT / "internal/db/002_snapshot_v1_up.sql"
DOWN = ROOT / "internal/db/002_snapshot_v1_down.sql"
HOST = os.environ.get("PGHOST", "127.0.0.1")
PORT = os.environ.get("PGPORT", "5432")
ADMIN_USER = os.environ.get("PGUSER", "smarton_ci")
ADMIN_PASSWORD = os.environ["PGPASSWORD"]
DB = "smarton_w07"
DEP_DB = "smarton_w07_dependent"
ROLES = {
    "snapshot_owner": "smarton_synthetic_owner_only",
    "snapshot_reader": "smarton_synthetic_reader_only",
    "snapshot_seed": "smarton_synthetic_seed_only",
    "budget_fixture": "smarton_synthetic_budget_only",
    "snapshot_revoke": "smarton_synthetic_revoke_only",
}
CHECKS = []


def record(name, passed, detail):
    CHECKS.append({"name": name, "pass": bool(passed), "detail": detail})


def check(name, fn):
    try:
        detail = fn()
    except Exception as error:  # Retain failure and stop only this assertion group.
        import traceback
        detail = {"error": type(error).__name__,
                  "sqlstate": getattr(error, "sqlstate", None),
                  "at": traceback.format_exc().splitlines()[-3:]}
        record(name, False, detail)
        return None
    record(name, True, detail)
    return detail


def connect(user, password, db=DB, autocommit=False):
    return psycopg.connect(host=HOST, port=PORT, user=user, password=password,
                           dbname=db, autocommit=autocommit)


def admin_connect(db="postgres"):
    return connect(ADMIN_USER, ADMIN_PASSWORD, db=db, autocommit=True)


def psql(role, db, path):
    env = dict(os.environ, PGPASSWORD=ROLES[role], PGDATABASE=db)
    return subprocess.run(
        ["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", HOST,
         "-p", str(PORT), "-U", role, "-d", db, "-f", str(path)],
        env=env, text=True, capture_output=True)


def bind(conn, tenant):
    conn.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))


def scalar(conn, query, params=()):
    return conn.execute(query, params).fetchone()[0]


def error_code(fn):
    try:
        fn()
    except psycopg.Error as error:
        return getattr(error, "sqlstate", None) or error.pgcode
    return None


def schema_signature(db=DB, owner=ROLES["snapshot_owner"]):
    with connect("snapshot_owner", owner, db=db, autocommit=True) as conn:
        tables = conn.execute("""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='snapshot_v1' AND c.relkind='r' ORDER BY c.relname
        """).fetchall()
        policies = conn.execute("""
            SELECT tablename, policyname, cmd, roles::text, qual, with_check
            FROM pg_policies WHERE schemaname='snapshot_v1'
            ORDER BY tablename, policyname
        """).fetchall()
        grants = conn.execute("""
            SELECT grantee, table_name, privilege_type
            FROM information_schema.role_table_grants
            WHERE table_schema='snapshot_v1'
              AND grantee IN ('snapshot_reader','snapshot_seed','budget_fixture',
                              'snapshot_owner','PUBLIC')
            ORDER BY grantee, table_name, privilege_type
        """).fetchall()
        column_grants = conn.execute("""
            SELECT grantee, table_name, column_name, privilege_type
            FROM information_schema.column_privileges
            WHERE table_schema='snapshot_v1'
              AND grantee IN ('snapshot_reader','snapshot_seed','budget_fixture',
                              'snapshot_owner','PUBLIC')
            ORDER BY grantee, table_name, column_name, privilege_type
        """).fetchall()
        schema_exists = scalar(conn, "SELECT count(*) FROM pg_namespace WHERE nspname='snapshot_v1'")
    return {"schema_exists": schema_exists, "tables": [list(r) for r in tables],
            "policies": [list(r) for r in policies],
            "table_grants": [list(r) for r in grants],
            "column_grants": [list(r) for r in column_grants]}


def setup_roles():
    with admin_connect() as conn:
        for name, password in ROLES.items():
            conn.execute(sql.SQL("""
                CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB
                NOCREATEROLE NOREPLICATION NOBYPASSRLS
            """).format(sql.Identifier(name), sql.Literal(password)))
        for name in (DB, DEP_DB):
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(
                sql.Identifier(name)))


def apply_up(db=DB):
    result = psql("snapshot_owner", db, UP)
    if result.returncode:
        raise AssertionError(f"up failed: {result.stderr[-500:]}")
    return schema_signature(db)


def down_sqlstate(db=DEP_DB):
    """Execute Down statement by statement and return the first SQLSTATE."""
    text = "\n".join(line for line in DOWN.read_text().splitlines()
                     if not line.lstrip().startswith("--"))
    parts = [part.strip() for part in text.replace("BEGIN;", "", 1)
             .rsplit("COMMIT;", 1)[0].split(";") if part.strip()]
    with connect("snapshot_owner", ROLES["snapshot_owner"], db=db) as conn:
        try:
            with conn.transaction():
                for part in parts:
                    conn.execute(part)
        except psycopg.Error as error:
            return getattr(error, "sqlstate", None) or error.pgcode, None
    return None, conn


def apply_down(db=DB):
    return psql("snapshot_owner", db, DOWN)


def migration_checks():
    first = apply_up()
    expected = ["budget", "membership", "outbox", "read_grant", "reservation",
                "snapshot", "source", "tenant"]
    record("migration_up", True,
           {"schema_exists": first["schema_exists"], "tables": first["tables"],
            "policy_count": len(first["policies"])})
    assert first["schema_exists"] == 1
    assert [t[0] for t in first["tables"]] == expected
    assert all(t[1] is True and t[2] is True for t in first["tables"])
    assert len(first["policies"]) == 8
    assert all(p[1] == "tenant_boundary" for p in first["policies"])

    down = apply_down()
    absent = schema_signature()
    record("migration_down", down.returncode == 0 and absent["schema_exists"] == 0,
           {"exit": down.returncode, "schema_exists": absent["schema_exists"],
            "stderr_tail": down.stderr[-120:]})
    assert down.returncode == 0 and absent["schema_exists"] == 0

    second = apply_up()
    record("migration_reapply_same", second == first,
           {"same_signature": second == first,
            "tables": [t[0] for t in second["tables"]],
            "policy_count": len(second["policies"]),
            "grant_rows": len(second["table_grants"]),
            "column_grant_rows": len(second["column_grants"])})
    assert second == first


def role_attribute_checks():
    expected_roles = sorted(ROLES)
    with connect("snapshot_owner", ROLES["snapshot_owner"], autocommit=True) as conn:
        rows = conn.execute("""
            SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole,
                   rolinherit, rolreplication, rolcanlogin
            FROM pg_roles WHERE rolname = ANY(%s) ORDER BY rolname
        """, (expected_roles,)).fetchall()
        memberships = conn.execute("""
            SELECT count(*) FROM pg_auth_members m
            JOIN pg_roles r ON r.oid=m.member
            JOIN pg_roles g ON g.oid=m.roleid
            WHERE r.rolname = ANY(%s) OR g.rolname = ANY(%s)
        """, (expected_roles, expected_roles)).fetchone()[0]
        schema_priv = {role: conn.execute(
            "SELECT has_schema_privilege(%s, 'snapshot_v1', 'CREATE')", (role,)).fetchone()[0]
            for role in expected_roles if role != "snapshot_owner"}
        public_rows = conn.execute("""
            SELECT count(*) FROM information_schema.role_table_grants
            WHERE table_schema='snapshot_v1' AND grantee='PUBLIC'
        """).fetchone()[0]
        reader_private = {}
        for table in ("budget", "reservation", "outbox"):
            reader_private[table] = conn.execute(
                "SELECT has_table_privilege('snapshot_reader', %s, 'SELECT')",
                (f"snapshot_v1.{table}",)).fetchone()[0]
        reader_writes = {
            f"{role}.{table}": conn.execute(
                "SELECT has_table_privilege(%s, %s, %s)",
                (role, f"snapshot_v1.{table}", privilege)).fetchone()[0]
            for role, table, privilege in [
                ("snapshot_reader", "snapshot", "INSERT"),
                ("snapshot_reader", "snapshot", "UPDATE"),
                ("snapshot_reader", "snapshot", "DELETE"),
                ("snapshot_seed", "snapshot", "UPDATE"),
                ("snapshot_seed", "snapshot", "DELETE"),
                ("budget_fixture", "budget", "INSERT"),
            ]}
    ok = (len(rows) == len(ROLES)
          and all(not any(r[1:5]) and r[5] is False and r[6] is False and r[7] is True
                  for r in rows)
          and memberships == 0 and not any(schema_priv.values())
          and public_rows == 0 and not any(reader_private.values())
          and not any(reader_writes.values()))
    record("role_attributes_and_grants", ok,
           {"roles": [list(r) for r in rows], "role_memberships": memberships,
            "nonowner_schema_create": schema_priv, "public_grants": public_rows,
            "reader_private_table_select": reader_private,
            "unexpected_writes": reader_writes})
    assert ok


def dependent_view_check():
    second = apply_up(DEP_DB)
    assert second["schema_exists"] == 1
    with connect("snapshot_owner", ROLES["snapshot_owner"], db=DEP_DB,
                 autocommit=True) as conn:
        conn.execute("CREATE VIEW snapshot_v1.dependent_view AS SELECT tenant_id FROM snapshot_v1.tenant")
    sqlstate, _ = down_sqlstate()
    after = schema_signature(DEP_DB)
    ok = (sqlstate == "2BP01" and after["schema_exists"] == 1
          and len(after["tables"]) == 8 and len(after["policies"]) == 8)
    record("dependent_view_rolls_back_down", ok,
           {"sqlstate": sqlstate, "schema_exists": after["schema_exists"],
            "tables": len(after["tables"]), "policies": len(after["policies"])})
    assert ok


def seed_fixture():
    """Seed both tenants through the restricted loader with tenant-bound transactions."""
    with connect("snapshot_seed", ROLES["snapshot_seed"]) as conn:
        for tenant, statements in {
            "Lale": [
                ("INSERT INTO snapshot_v1.tenant VALUES ('Lale')", ()),
                ("INSERT INTO snapshot_v1.source VALUES ('Lale','fiyat-cent','verified'),"
                 "('Lale','özet','verified'),('Lale','ek-kaynak','verified')", ()),
                ("INSERT INTO snapshot_v1.membership VALUES "
                 "('Lale','Okur','viewer',true),('Lale','Askıda','viewer',false),"
                 "('Lale','Yeni','viewer',true)", ()),
                ("INSERT INTO snapshot_v1.read_grant VALUES "
                 "('Lale','Okur','fiyat-cent',ARRAY['snapshot:read'],true,2000),"
                 "('Lale','Okur','özet',ARRAY['snapshot:read'],true,2000),"
                 "('Lale','Yeni','ek-kaynak',ARRAY['snapshot:read'],true,2000)", ()),
                ("INSERT INTO snapshot_v1.snapshot VALUES "
                 "('Lale','fiyat',1,'fiyat-cent',1500,450),"
                 "('Lale','özet',1,'özet',1500,12)", ()),
                ("INSERT INTO snapshot_v1.budget (tenant_id,kind,period_start,currency,cap) "
                 "VALUES ('Lale','operating','2026-12-01','USD',100),"
                 "('Lale','ads','2026-12-01','USD',0)", ()),
            ],
            "Çam": [
                ("INSERT INTO snapshot_v1.tenant VALUES ('Çam')", ()),
                ("INSERT INTO snapshot_v1.source VALUES ('Çam','yalnız-cam','verified'),"
                 "('Çam','özet','verified')", ()),
                ("INSERT INTO snapshot_v1.membership VALUES "
                 "('Çam','Okur','viewer',true),('Çam','CamSub','viewer',true)", ()),
                ("INSERT INTO snapshot_v1.read_grant VALUES "
                 "('Çam','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
                ("INSERT INTO snapshot_v1.snapshot VALUES "
                 "('Çam','özet',1,'özet',1500,37)", ()),
                ("INSERT INTO snapshot_v1.budget (tenant_id,kind,period_start,currency,cap) "
                 "VALUES ('Çam','operating','2026-12-01','USD',100)", ()),
            ],
        }.items():
            with conn.transaction():
                bind(conn, tenant)
                for query, params in statements:
                    conn.execute(query, params)


def write_checks():
    def run_as(role, tenant, query, params=()):
        with connect(role, ROLES[role]) as conn:
            with conn.transaction():
                if tenant is not None:
                    bind(conn, tenant)
                conn.execute(query, params)

    cases = [
        ("reader_insert_tenant", "snapshot_reader", None,
         "INSERT INTO snapshot_v1.tenant VALUES ('Yabancı')", "42501"),
        ("reader_update_snapshot", "snapshot_reader", None,
         "UPDATE snapshot_v1.snapshot SET total=999 WHERE tenant_id='Lale'", "42501"),
        ("reader_delete_membership", "snapshot_reader", None,
         "DELETE FROM snapshot_v1.membership WHERE tenant_id='Lale'", "42501"),
        ("seed_cross_tenant_insert", "snapshot_seed", "Lale",
         "INSERT INTO snapshot_v1.tenant VALUES ('Yabancı')", "42501"),
        ("seed_cross_tenant_source_fk", "snapshot_seed", "Lale",
         "INSERT INTO snapshot_v1.snapshot VALUES "
         "('Lale','çapraz',2,'yalnız-cam',1500,1)", "23503"),
        ("seed_cross_tenant_subject_fk", "snapshot_seed", "Lale",
         "INSERT INTO snapshot_v1.read_grant VALUES "
         "('Lale','CamSub','fiyat-cent',ARRAY['snapshot:read'],true,2000)", "23503"),
        ("seed_duplicate_version", "snapshot_seed", "Lale",
         "INSERT INTO snapshot_v1.snapshot VALUES "
         "('Lale','fiyat',1,'fiyat-cent',1500,999)", "23505"),
        ("seed_extra_scope", "snapshot_seed", "Lale",
         "INSERT INTO snapshot_v1.read_grant VALUES "
         "('Lale','Yeni','ek-kaynak',ARRAY['snapshot:read','snapshot:write'],true,2000)", "23514"),
        ("seed_update_denied", "snapshot_seed", "Lale",
         "UPDATE snapshot_v1.snapshot SET total=999 WHERE tenant_id='Lale'", "42501"),
        ("seed_delete_denied", "snapshot_seed", "Lale",
         "DELETE FROM snapshot_v1.membership WHERE tenant_id='Lale'", "42501"),
        ("reader_select_budget_denied", "snapshot_reader", "Lale",
         "SELECT count(*) FROM snapshot_v1.budget", "42501"),
        ("reader_select_reservation_denied", "snapshot_reader", "Lale",
         "SELECT count(*) FROM snapshot_v1.reservation", "42501"),
        ("reader_select_outbox_denied", "snapshot_reader", "Lale",
         "SELECT count(*) FROM snapshot_v1.outbox", "42501"),
    ]
    observed = {}
    for name, role, tenant, query, expected in cases:
        observed[name] = error_code(lambda role=role, tenant=tenant, query=query:
                                    run_as(role, tenant, query))
    ok = all(observed[name] == expected for name, *_ , expected in cases)
    record("t18_write_denials_and_constraints", ok, observed)
    assert ok


def rls_read_checks():
    with connect("snapshot_reader", ROLES["snapshot_reader"]) as conn:
        unbound = {}
        for table in ("membership", "source", "read_grant", "snapshot"):
            unbound[table] = scalar(conn, f"SELECT count(*) FROM snapshot_v1.{table}")
        conn.commit()
        conn.execute("SELECT set_config('smarton.tenant', 'Lale', true)")
        lale = {}
        for table in ("membership", "source", "read_grant", "snapshot"):
            lale[table] = conn.execute(
                f"SELECT DISTINCT tenant_id FROM snapshot_v1.{table} ORDER BY 1").fetchall()
        conn.commit()
        # Same physical session: no transaction-local tenant leaks after commit.
        after_commit = {table: scalar(conn, f"SELECT count(*) FROM snapshot_v1.{table}")
                        for table in ("membership", "source", "read_grant", "snapshot")}
        conn.rollback()
        conn.execute("SELECT set_config('smarton.tenant', 'Çam', true)")
        cam = conn.execute(
            "SELECT DISTINCT tenant_id FROM snapshot_v1.snapshot ORDER BY 1").fetchall()
        conn.rollback()
        after_rollback = scalar(conn, "SELECT count(*) FROM snapshot_v1.snapshot")
    ok = (not any(unbound.values()) and
          all(rows == [("Lale",)] for rows in lale.values()) and
          not any(after_commit.values()) and cam == [("Çam",)] and after_rollback == 0)
    record("t34_rls_bound_and_reset_same_session", ok,
           {"unbound_counts": unbound, "lale_visible_tenants": lale,
            "after_commit_counts": after_commit, "cam_visible_tenants": cam,
            "after_rollback_count": after_rollback})
    assert ok


def main():
    setup_roles()
    check("migration_and_reapply", migration_checks)
    check("role_attribute_and_grant_checks", role_attribute_checks)
    check("dependent_view_rollback", dependent_view_check)
    check("seed_fixture", seed_fixture)
    check("t18_write_checks", write_checks)
    check("t34_rls_read_checks", rls_read_checks)
    failures = [c["name"] for c in CHECKS if not c["pass"]]
    evidence = {
        "kind": "smarton-w07-postgres-evidence-v1",
        "candidate": os.environ.get("PR_CANDIDATE", ""),
        "workflow_revision": os.environ.get("WORKFLOW_SHA", ""),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "job": os.environ.get("GITHUB_JOB", ""),
        "migration_source": "f6c97f30ba2b3aae88c04cb6f768026abe904fe5:internal/auth/W07.md",
        "migration_files": ["internal/db/002_snapshot_v1_up.sql",
                            "internal/db/002_snapshot_v1_down.sql"],
        "postgres_version": scalar(admin_connect(), "SELECT version()"),
        "psycopg_version": getattr(psycopg, "__version__", "unknown"),
        "checks": CHECKS,
        "passed": sum(c["pass"] for c in CHECKS),
        "failed": failures,
    }
    Path("w07-evidence.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: evidence[k] for k in
                      ("candidate", "workflow_revision", "run_id", "job",
                       "passed", "failed")}, sort_keys=True))
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
