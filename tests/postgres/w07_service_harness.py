"""Real PostgreSQL 16 checks for D04 reader and D02 service contracts.

All roles, data and identifiers are synthetic disposable fixtures. Candidate
sources are pinned in the job evidence and copied unchanged from worker heads.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import traceback
from time import time as epoch_time

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from internal.auth.postgres import PostgresSnapshotReader  # noqa: E402
from internal.contracts.service import Context, Service, Submission  # noqa: E402

UP = ROOT / "internal/db/002_snapshot_v1_up.sql"
REVOKE_UP = ROOT / "internal/db/003_snapshot_revocation_up.sql"
HOST = os.environ.get("PGHOST", "127.0.0.1")
PORT = os.environ.get("PGPORT", "5432")
ADMIN_USER = os.environ.get("PGUSER", "smarton_ci")
ADMIN_PASSWORD = os.environ["PGPASSWORD"]
DB = "smarton_w07_service"
ROLES = {
    "snapshot_owner": "smarton_synthetic_owner_only",
    "snapshot_reader": "smarton_synthetic_reader_only",
    "snapshot_seed": "smarton_synthetic_seed_only",
    "budget_fixture": "smarton_synthetic_budget_only",
    "snapshot_revoke": "smarton_synthetic_revoke_only",
}
CHECKS = []


class TrackedCursor:
    def __init__(self, cursor, log):
        self._cursor = cursor
        self._log = log

    def execute(self, query, params=None):
        entry = {"query": " ".join(query.split()), "params": params,
                 "rows": None}
        self._log.append(entry)
        self._current = entry
        if params is None:
            return self._cursor.execute(query)
        return self._cursor.execute(query, params)

    def fetchall(self):
        rows = self._cursor.fetchall()
        if getattr(self, "_current", None) is not None:
            self._current["rows"] = [list(row) for row in rows]
        return rows

    def fetchone(self):
        row = self._cursor.fetchone()
        if getattr(self, "_current", None) is not None:
            self._current["rows"] = [] if row is None else [list(row)]
        return row

    def close(self):
        return self._cursor.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class WrappedConnection:
    """Real psycopg connection with replayable cursor/fetch observations."""

    def __init__(self, raw, *, close_error=False, commit_error=False,
                 keep_open=False):
        self.raw = raw
        self.autocommit = raw.autocommit
        self.log = []
        self.close_calls = 0
        self.commit_calls = 0
        self.rollback_calls = 0
        self._close_error = close_error
        self._commit_error = commit_error
        self._keep_open = keep_open

    def cursor(self):
        return TrackedCursor(self.raw.cursor(), self.log)

    def commit(self):
        self.commit_calls += 1
        if self._commit_error:
            raise RuntimeError("synthetic commit failure")
        return self.raw.commit()

    def rollback(self):
        self.rollback_calls += 1
        return self.raw.rollback()

    def close(self):
        self.close_calls += 1
        if self._close_error:
            raise RuntimeError("synthetic close failure")
        if not self._keep_open:
            return self.raw.close()

    def query_log(self):
        return self.log

    def lookup_rows(self):
        lookups = [entry["rows"] for entry in self.log
                   if entry["query"].startswith("WITH request(")]
        return lookups


def record(name, passed, detail):
    CHECKS.append({"name": name, "pass": bool(passed), "detail": detail})


def check(name, fn):
    try:
        detail = fn()
    except Exception as error:
        detail = {"error": type(error).__name__,
                  "sqlstate": getattr(error, "sqlstate", None),
                  "at": traceback.format_exc().splitlines()[-3:]}
        record(name, False, detail)
        return None
    # A returned false predicate is a failure, not merely an executed case.
    record(name, type(detail) is dict and detail.get("pass") is True, detail)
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


def ensure_roles_and_database():
    with admin_connect() as conn:
        existing = {row[0] for row in conn.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)",
            (list(ROLES),)).fetchall()}
        for name, password in ROLES.items():
            if name not in existing:
                conn.execute(sql.SQL("""
                    CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER
                    NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
                """).format(sql.Identifier(name), sql.Literal(password)))
        exists = conn.execute("SELECT count(*) FROM pg_database WHERE datname=%s",
                              (DB,)).fetchone()[0]
        if not exists:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(
                sql.Identifier(DB)))


def apply_up():
    result = psql("snapshot_owner", DB, UP)
    if result.returncode:
        raise AssertionError(f"up failed: {result.stderr[-500:]}")


def apply_revocation_up():
    result = psql("snapshot_owner", DB, REVOKE_UP)
    if result.returncode:
        raise AssertionError("revocation migration failed")


def bind(conn, tenant):
    conn.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))


def seed():
    fixtures = {
        "Lale": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Lale')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Lale','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Lale','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Lale','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES ('Lale','özet',1,'özet',1500,12)", ()),
            ("INSERT INTO snapshot_v1.budget (tenant_id,kind,period_start,currency,cap) "
             "VALUES ('Lale','operating','2026-12-01','USD',100)", ()),
        ],
        "Çam": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Çam')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Çam','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Çam','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Çam','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES "
             "('Çam','özet',1,'özet',1500,37),('Çam','yalnız',1,'özet',1500,99)", ()),
            ("INSERT INTO snapshot_v1.budget (tenant_id,kind,period_start,currency,cap) "
             "VALUES ('Çam','operating','2026-12-01','USD',100)", ()),
        ],
        "Ege": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Ege')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Ege','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Ege','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Ege','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES "
             "('Ege','özet',1,'özet',200,450),('Ege','özet',2,'özet',300,451)", ()),
        ],
        "Kuzey": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Kuzey')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Kuzey','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Kuzey','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Kuzey','Okur','özet',ARRAY['snapshot:read'],true,200)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES ('Kuzey','özet',1,'özet',1500,77)", ()),
        ],
        "Sıfır": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Sıfır')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Sıfır','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Sıfır','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Sıfır','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES ('Sıfır','özet',1,'özet',1500,0)", ()),
        ],
        "İptal": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('İptal')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('İptal','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('İptal','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('İptal','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES ('İptal','özet',1,'özet',1500,55)", ()),
        ],
        "Yedi": [
            ("INSERT INTO snapshot_v1.tenant VALUES ('Yedi')", ()),
            ("INSERT INTO snapshot_v1.membership VALUES ('Yedi','Okur','viewer',true)", ()),
            ("INSERT INTO snapshot_v1.source VALUES ('Yedi','özet','verified')", ()),
            ("INSERT INTO snapshot_v1.read_grant VALUES "
             "('Yedi','Okur','özet',ARRAY['snapshot:read'],true,2000)", ()),
            ("INSERT INTO snapshot_v1.snapshot VALUES ('Yedi','özet',1,'özet',1500,70)", ()),
        ],
    }
    with connect("snapshot_seed", ROLES["snapshot_seed"]) as conn:
        for tenant, statements in fixtures.items():
            with conn.transaction():
                bind(conn, tenant)
                for query, params in statements:
                    conn.execute(query, params)


def owner_execute(tenant, query, params=()):
    with connect("snapshot_owner", ROLES["snapshot_owner"]) as conn:
        with conn.transaction():
            bind(conn, tenant)
            conn.execute(query, params)


def revoke_execute(tenant, query, params=()):
    with connect("snapshot_revoke", ROLES["snapshot_revoke"]) as conn:
        with conn.transaction():
            bind(conn, tenant)
            cursor = conn.execute(query, params)
            if cursor.rowcount != 1 or cursor.fetchall() != [(False,)]:
                raise AssertionError("expected one verified revocation")


def raw_connection(*, close_error=False, commit_error=False, keep_open=False):
    raw = connect("snapshot_reader", ROLES["snapshot_reader"])
    return WrappedConnection(raw, close_error=close_error,
                             commit_error=commit_error, keep_open=keep_open)


def reader_for(connect_fn, *, clock=lambda: 199):
    events, intents = [], []
    reader = PostgresSnapshotReader(connect_fn, clock=clock,
                                    grant_trace=events.append,
                                    reconnect_trace=intents.append)
    return reader, events, intents


def service_for(reader):
    submitted = []
    probes = []

    def submit(context, key):
        submitted.append((context.tenant, key))
        return Submission.DENIED

    def queue_ready():
        probes.append("probe")
        return True

    service = Service.from_reader(reader, submit=submit, queue_ready=queue_ready)
    return service, submitted, probes


def t18_membership_loss_at_lookup():
    side = {"fired": False}

    def clock():
        if not side["fired"]:
            revoke_execute("İptal", "UPDATE snapshot_v1.membership SET active=false "
                          "WHERE tenant_id=%s AND subject=%s RETURNING active", ("İptal", "Okur"))
            side["fired"] = True
        return 199

    leases = []

    def connect_fn():
        conn = raw_connection()
        leases.append(conn)
        return conn

    reader, events, intents = reader_for(connect_fn, clock=clock)
    result = reader.handle(
        __import__("internal.auth.snapshots", fromlist=["Principal"]).Principal(
            "İptal", "Okur", True), "GET", "/v1/snapshots/özet/versions/1")
    log = leases[0].lookup_rows()
    queries = [entry["query"] for entry in leases[0].log]
    ok = (result.status == 403 and result.body == {} and len(leases) == 1
          and len(log) == 1 and log[0] == []
          and len(queries) == 5 and events == [] and intents == []
          and leases[0].commit_calls == 1 and leases[0].close_calls == 1)
    return {"pass": ok, "status": result.status, "body": result.body,
            "lookup_rows": log, "query_count": len(queries),
            "events": events, "intents": [sorted(x) for x in intents],
            "lease_count": len(leases)}


def t18_grant_revocation_sequence_through_service():
    side = {"fired": False}

    def clock():
        if not side["fired"]:
            revoke_execute("Yedi", "UPDATE snapshot_v1.read_grant SET active=false "
                          "WHERE tenant_id=%s AND subject=%s AND source_ref=%s RETURNING active",
                          ("Yedi", "Okur", "özet"))
            side["fired"] = True
        return 199

    leases = []

    def connect_fn():
        conn = raw_connection()
        leases.append(conn)
        return conn

    reader, events, intents = reader_for(connect_fn, clock=clock)
    service, submitted, probes = service_for(reader)
    calls = [
        ("Yedi", "/v1/snapshots/özet/versions/1"),
        ("Çam", "/v1/snapshots/özet/versions/1"),
        ("Yedi", "/v1/snapshots/özet/versions/1"),
    ]
    responses = []
    for tenant, path in calls:
        context = Context(tenant, "Okur", True, False)
        response = service.handle(context, "GET", path)
        responses.append({"status": response.status, "body": response.body,
                          "headers": response.headers})
    lookup_rows = [conn.lookup_rows() for conn in leases]
    ok = (responses[0]["status"] == 403 and responses[0]["body"] == {}
          and responses[1]["status"] == 200
          and responses[1]["body"] == {"name": "özet", "version": 1, "total": 37}
          and responses[2]["status"] == 403 and responses[2]["body"] == {}
          and all(r["headers"] == {"Cache-Control": "no-store"} for r in responses)
          and lookup_rows == [[[[403, None, True]]],
                              [[[200, 37, False]]],
                              [[[403, None, True]]]]
          and events == ["RECONNECT_REQUIRED", "READ_ONLY", "RECONNECT_REQUIRED"]
          and intents == [frozenset({"snapshot:read"}),
                          frozenset({"snapshot:read"})]
          and len(leases) == 3
          and all(conn.commit_calls == 1 and conn.close_calls == 1 for conn in leases)
          and submitted == [] and probes == [])
    return {"pass": ok, "responses": responses, "lookup_rows": lookup_rows,
            "events": events, "intents": [sorted(x) for x in intents],
            "lease_count": len(leases), "submitted": submitted,
            "queue_probes": probes}


def t18_binding_reset_same_physical_session():
    raw = connect("snapshot_reader", ROLES["snapshot_reader"])
    wrapper = WrappedConnection(raw, keep_open=True)
    reader, events, intents = reader_for(lambda: wrapper)
    service, submitted, probes = service_for(reader)
    first = service.handle(Context("Lale", "Okur", True, False), "GET",
                           "/v1/snapshots/özet/versions/1")
    raw_after_first = None
    with raw.cursor() as cur:
        cur.execute("SELECT nullif(current_setting('smarton.tenant', true), '')")
        raw_after_first = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM snapshot_v1.snapshot")
        first_count = cur.fetchone()[0]
    raw.rollback()
    second = service.handle(Context("Çam", "Okur", True, False), "GET",
                            "/v1/snapshots/özet/versions/1")
    with raw.cursor() as cur:
        cur.execute("SELECT nullif(current_setting('smarton.tenant', true), '')")
        raw_after_second = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM snapshot_v1.snapshot")
        second_count = cur.fetchone()[0]
    raw.rollback()
    # A residual session-level tenant must be rejected before any lookup.
    with raw.cursor() as cur:
        cur.execute("SELECT set_config('smarton.tenant', 'Çam', false)")
    raw.commit()
    before_residual = len(wrapper.log)
    residual = service.handle(Context("Lale", "Okur", True, False), "GET",
                              "/v1/snapshots/özet/versions/1")
    residual_log = wrapper.log[before_residual:]
    residual_bind = any("set_config('smarton.tenant'" in e["query"]
                        for e in residual_log)
    with raw.cursor() as cur:
        cur.execute("SELECT set_config('smarton.tenant', '', false)")
    raw.commit()
    raw.close()
    ok = (first.status == 200 and first.body == {"name": "özet", "version": 1, "total": 12}
          and second.status == 200 and second.body == {"name": "özet", "version": 1, "total": 37}
          and raw_after_first is None and raw_after_second is None
          and first_count == 0 and second_count == 0
          and residual.status == 503 and residual.body == {}
          and not residual_bind
          and events == ["READ_ONLY", "READ_ONLY"]
          and intents == [] and submitted == [] and probes == []
          and wrapper.commit_calls == 2 and wrapper.rollback_calls == 1
          and wrapper.close_calls == 3)
    return {"pass": ok, "first": [first.status, first.body],
            "second": [second.status, second.body],
            "after_first_binding": raw_after_first, "first_visible_rows": first_count,
            "after_second_binding": raw_after_second, "second_visible_rows": second_count,
            "residual": [residual.status, residual.body],
            "residual_bind_executed": residual_bind,
            "events": events, "intents": [sorted(x) for x in intents],
            "commit_calls": wrapper.commit_calls,
            "rollback_calls": wrapper.rollback_calls,
            "close_calls": wrapper.close_calls}


def t18_commit_and_close_failure_suppress_result():
    results = {}
    for mode in ("commit_error", "close_error"):
        leases = []

        def connect_fn(mode=mode):
            conn = raw_connection(close_error=(mode == "close_error"),
                                  commit_error=(mode == "commit_error"),
                                  keep_open=False)
            leases.append(conn)
            return conn

        reader, events, intents = reader_for(connect_fn)
        service, submitted, probes = service_for(reader)
        response = service.handle(Context("Lale", "Okur", True, False), "GET",
                                  "/v1/snapshots/özet/versions/1")
        results[mode] = {
            "status": response.status, "body": response.body, "events": events,
            "intents": [sorted(x) for x in intents], "leases": len(leases),
            "rollback_calls": leases[0].rollback_calls,
            "commit_calls": leases[0].commit_calls,
            "close_calls": leases[0].close_calls,
            "submitted": submitted, "probes": probes,
        }
        if mode == "commit_error":
            try:
                leases[0].raw.close()
            except Exception:
                pass
    ok = all(item["status"] == 503 and item["body"] == {} and item["events"] == []
             and item["intents"] == [] and item["leases"] == 1
             and item["commit_calls"] == 1 and item["close_calls"] == 1
             and item["rollback_calls"] == (1 if mode == "commit_error" else 0)
             and item["submitted"] == [] and item["probes"] == []
             for mode, item in results.items())
    return {"pass": ok, "modes": results}


def t18_health_identity_and_readiness_isolation():
    leases = []

    def connect_fn():
        conn = raw_connection()
        leases.append(conn)
        return conn

    reader, events, intents = reader_for(connect_fn)
    service, submitted, probes = service_for(reader)
    health = service.handle(None, "GET", "/health")
    health_after_identity = len(leases), len(probes)
    invalid = [
        service.handle(None, "GET", "/v1/snapshots/özet/versions/1"),
        service.handle(Context("Lale", "Okur", False), "GET",
                       "/v1/snapshots/özet/versions/1"),
        service.handle(Context("Lale", "Okur", True, False), "GET",
                       "/v1/snapshots/özet/versions/1?tenant=Çam"),
        service.handle(Context("Lale", "Okur", True, False), "GET",
                       "/v1/snapshots/özet/versions/1", body={"tenant": "Çam"}),
    ]
    after_invalid = len(leases)
    ready = service.handle(None, "GET", "/ready")
    probes_after_ready = len(probes)
    # Missing lookup privilege on one table must fail /ready without a queue probe.
    owner_execute("Lale", "REVOKE SELECT ON snapshot_v1.snapshot FROM snapshot_reader")
    missing_ready = service.handle(None, "GET", "/ready")
    probes_after_missing = len(probes)
    health_when_missing = service.handle(None, "GET", "/health")
    owner_execute("Lale", "GRANT SELECT ON snapshot_v1.snapshot TO snapshot_reader")
    # One table with inactive RLS flag must independently fail /ready.
    owner_execute("Lale", "ALTER TABLE snapshot_v1.membership DISABLE ROW LEVEL SECURITY")
    disabled_ready = service.handle(None, "GET", "/ready")
    probes_after_disabled = len(probes)
    owner_execute("Lale", "ALTER TABLE snapshot_v1.membership ENABLE ROW LEVEL SECURITY")
    owner_execute("Lale", "ALTER TABLE snapshot_v1.membership FORCE ROW LEVEL SECURITY")
    restored_ready = service.handle(None, "GET", "/ready")
    # A non-bool truthy queue probe is not sufficient for 200.
    class NonBoolQueue:
        def __call__(self):
            return 1

    strict = Service.from_reader(
        reader, submit=lambda c, k: Submission.DENIED,
        queue_ready=NonBoolQueue())
    non_bool_ready = strict.handle(None, "GET", "/ready")
    ok = (health.status == 200 and health.body == {"status": "OK"}
          and health_after_identity == (0, 0)
          and [r.status for r in invalid] == [401, 403, 400, 400]
          and all(r.body == {} and r.headers == {"Cache-Control": "no-store"}
                  for r in invalid)
          and after_invalid == 0
          and ready.status == 200 and ready.body == {"status": "READY"}
          and probes_after_ready == 1
          and missing_ready.status == 503 and missing_ready.body == {}
          and probes_after_missing == 1 and health_when_missing.status == 200
          and disabled_ready.status == 503 and disabled_ready.body == {}
          and probes_after_disabled == 1
          and restored_ready.status == 200 and len(probes) == 2
          and non_bool_ready.status == 503
          and events == [] and intents == [] and submitted == [])
    return {"pass": ok, "health": [health.status, health.body],
            "health_probe_snapshot": health_after_identity,
            "invalid_statuses": [r.status for r in invalid],
            "invalid_lease_count": after_invalid,
            "ready": [ready.status, ready.body], "probes_after_ready": probes_after_ready,
            "missing_privilege_ready": [missing_ready.status, missing_ready.body],
            "probes_after_missing": probes_after_missing,
            "health_while_broken": health_when_missing.status,
            "inactive_rls_ready": [disabled_ready.status, disabled_ready.body],
            "probes_after_disabled": probes_after_disabled,
            "restored_ready": restored_ready.status,
            "non_bool_queue_ready": non_bool_ready.status,
            "lease_count": len(leases), "events": events,
            "intents": [sorted(x) for x in intents]}


def t34_expiry_sequence_and_version_visibility():
    leases = []

    def connect_fn():
        conn = raw_connection()
        leases.append(conn)
        return conn

    now = [199]
    reader, events, intents = reader_for(connect_fn, clock=lambda: now[0])
    service, submitted, probes = service_for(reader)
    ege_199 = service.handle(Context("Ege", "Okur", True, False), "GET",
                             "/v1/snapshots/özet/versions/1")
    # Same request at 200: grant active, source verified, snapshot expired.
    now[0] = 200
    ege_200 = service.handle(Context("Ege", "Okur", True, False), "GET",
                             "/v1/snapshots/özet/versions/1")
    now[0] = 201
    ege_v1_at_201 = service.handle(Context("Ege", "Okur", True, False), "GET",
                                   "/v1/snapshots/özet/versions/1")
    ege_v2_at_201 = service.handle(Context("Ege", "Okur", True, False), "GET",
                                   "/v1/snapshots/özet/versions/2")
    kuzey_200 = service.handle(Context("Kuzey", "Okur", True, False), "GET",
                               "/v1/snapshots/özet/versions/1")
    # Independent inventories before foreign/absent miss.
    with connect("snapshot_owner", ROLES["snapshot_owner"]) as conn:
        before = {}
        for tenant in ("Lale", "Çam", "Ege", "Kuzey"):
            with conn.transaction():
                bind(conn, tenant)
                before[tenant] = [list(r) for r in conn.execute(
                    "SELECT name, version, total FROM snapshot_v1.snapshot "
                    "ORDER BY name, version").fetchall()]
    foreign = service.handle(Context("Lale", "Okur", True, False), "GET",
                             "/v1/snapshots/yalnız/versions/1")
    absent = service.handle(Context("Lale", "Okur", True, False), "GET",
                            "/v1/snapshots/özet/versions/99")
    with connect("snapshot_owner", ROLES["snapshot_owner"]) as conn:
        after = {}
        for tenant in ("Lale", "Çam", "Ege", "Kuzey"):
            with conn.transaction():
                bind(conn, tenant)
                after[tenant] = [list(r) for r in conn.execute(
                    "SELECT name, version, total FROM snapshot_v1.snapshot "
                    "ORDER BY name, version").fetchall()]
    lookup_rows = [conn.lookup_rows() for conn in leases]
    ok = (ege_199.status == 200 and ege_199.body == {"name": "özet", "version": 1, "total": 450}
          and ege_200.status == 409 and ege_200.body == {"status": "UNKNOWN"}
          and ege_v1_at_201.status == 409
          and ege_v1_at_201.body == {"status": "UNKNOWN"}
          and ege_v2_at_201.status == 200
          and ege_v2_at_201.body == {"name": "özet", "version": 2, "total": 451}
          and kuzey_200.status == 403 and kuzey_200.body == {}
          and foreign.status == 404 and foreign.body == {}
          and absent.status == 404 and absent.body == {}
          and foreign == absent
          and before == after
          and events == ["READ_ONLY", "READ_ONLY", "READ_ONLY", "READ_ONLY", "DENIED"]
          and intents == []
          and len(leases) == 7
          and lookup_rows[1] == [[[409, None, False]]]
          and lookup_rows[4] == [[[403, None, False]]]
          and submitted == [] and probes == []
          and all(conn.commit_calls == 1 and conn.close_calls == 1 for conn in leases))
    return {"pass": ok,
            "ege_199": [ege_199.status, ege_199.body],
            "ege_200": [ege_200.status, ege_200.body],
            "ege_v1_at_201": [ege_v1_at_201.status, ege_v1_at_201.body],
            "ege_v2_at_201": [ege_v2_at_201.status, ege_v2_at_201.body],
            "kuzey_200": [kuzey_200.status, kuzey_200.body],
            "foreign_404": [foreign.status, foreign.body],
            "absent_404": [absent.status, absent.body],
            "inventories_unchanged": before == after,
            "events": events, "intents": [sorted(x) for x in intents],
            "lease_count": len(leases), "lookup_rows": lookup_rows,
            "submitted": submitted, "queue_probes": probes}


def t34_valid_zero_and_single_clock_sample():
    calls = []

    def clock():
        calls.append("clock")
        return 150

    leases = []

    def connect_fn():
        conn = raw_connection()
        leases.append(conn)
        return conn

    reader, events, intents = reader_for(connect_fn, clock=clock)
    service, submitted, probes = service_for(reader)
    response = service.handle(Context("Sıfır", "Okur", True, False), "GET",
                              "/v1/snapshots/özet/versions/1")
    query = leases[0].log[-1]
    ok = (response.status == 200
          and response.body == {"name": "özet", "version": 1, "total": 0}
          and len(calls) == 1 and len(leases) == 1
          and query["params"] == ("Sıfır", "Okur", "özet", 1, 150)
          and events == ["READ_ONLY"] and intents == []
          and submitted == [] and probes == [])
    return {"pass": ok, "response": [response.status, response.body],
            "clock_calls": len(calls), "lookup_params": query["params"],
            "events": events, "intents": [sorted(x) for x in intents],
            "lease_count": len(leases)}


def main():
    ensure_roles_and_database()
    apply_up()
    apply_revocation_up()
    seed()
    check("w07_seed_fixture", lambda: {"pass": True, "database": DB})
    check("t18_membership_loss_at_lookup", t18_membership_loss_at_lookup)
    check("t18_grant_revocation_sequence_through_service",
          t18_grant_revocation_sequence_through_service)
    check("t18_binding_reset_same_physical_session",
          t18_binding_reset_same_physical_session)
    check("t18_commit_and_close_failure_suppress_result",
          t18_commit_and_close_failure_suppress_result)
    check("t18_health_identity_and_readiness_isolation",
          t18_health_identity_and_readiness_isolation)
    check("t34_expiry_sequence_and_version_visibility",
          t34_expiry_sequence_and_version_visibility)
    check("t34_valid_zero_and_single_clock_sample",
          t34_valid_zero_and_single_clock_sample)
    failures = [c["name"] for c in CHECKS if not c["pass"]]
    with admin_connect() as conn:
        version = conn.execute("SELECT version()").fetchone()[0]
    evidence = {
        "kind": "smarton-w07-service-postgres-evidence-v1",
        "candidate": os.environ.get("PR_CANDIDATE", ""),
        "workflow_revision": os.environ.get("WORKFLOW_SHA", ""),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "job": os.environ.get("GITHUB_JOB", ""),
        "source_pins": {
            "internal/auth/postgres.py": "60039e66b2e9acdd1e247610250266f7c73d352b",
            "internal/auth/snapshots.py": "60039e66b2e9acdd1e247610250266f7c73d352b",
            "internal/contracts/service.py": "038a6a0f835af97cb89cd0fed5cbefa3bc8cf394",
            "internal/db/002_snapshot_v1_up.sql": "f6c97f30ba2b3aae88c04cb6f768026abe904fe5",
        },
        "postgres_version": version,
        "psycopg_version": getattr(psycopg, "__version__", "unknown"),
        "checks": CHECKS,
        "passed": sum(c["pass"] for c in CHECKS),
        "failed": failures,
    }
    Path("w07-service-evidence.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True, default=list) + "\n")
    print(json.dumps({k: evidence[k] for k in
                      ("candidate", "workflow_revision", "run_id", "job",
                       "passed", "failed")}, sort_keys=True))
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
