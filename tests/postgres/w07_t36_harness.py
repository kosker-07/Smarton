"""Disposable PostgreSQL 16 checks for reviewed W07/W11 T36 budget protocol.

Every tenant, identity, amount and request below is synthetic. Two separately
seeded databases cover the same-key (A) and fresh-key (B) Çam controls.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, is_dataclass, replace
from datetime import date
from decimal import Decimal
from pathlib import Path
from threading import Event
import json
import os
import subprocess
import sys
import time
import traceback

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from internal.budget.postgres import (  # noqa: E402
    Decision, Request, StorageError, mark_unknown, reserve,
)

UP = ROOT / "internal/db/002_snapshot_v1_up.sql"
HOST = os.environ.get("PGHOST", "127.0.0.1")
PORT = os.environ.get("PGPORT", "5432")
ADMIN_USER = os.environ.get("PGUSER", "smarton_ci")
ADMIN_PASSWORD = os.environ["PGPASSWORD"]
DBS = {"A": "smarton_w07_t36_a", "B": "smarton_w07_t36_b"}
ROLES = {
    "snapshot_owner": "smarton_synthetic_owner_only",
    "snapshot_reader": "smarton_synthetic_reader_only",
    "snapshot_seed": "smarton_synthetic_seed_only",
    "budget_fixture": "smarton_synthetic_budget_only",
    "snapshot_revoke": "smarton_synthetic_revoke_only",
}
A = Request("A", "operating", date(2026, 12, 1), "USD", 60)
B = replace(A, key="B")
C = replace(A, key="C", amount=41)
AD = replace(A, key="AD", kind="ads", amount=1)
DEC = A.period
JAN = date(2027, 1, 1)
CHECKS = []
EVIDENCE = {"variants": {}}


class TraceCursor:
    def __init__(self, cursor, trace):
        self._cursor = cursor
        self._trace = trace
        self._current = None

    def execute(self, query, params=None):
        entry = {"op": "execute", "verb": " ".join(query.split()).split()[0],
                 "query": " ".join(query.split()), "params": safe(params),
                 "rowcount": None, "rows": None, "sqlstate": None}
        self._trace.append(entry)
        self._current = entry
        try:
            result = self._cursor.execute(query) if params is None else self._cursor.execute(query, params)
            if self._cursor.rowcount is not None and self._cursor.rowcount >= 0:
                entry["rowcount"] = self._cursor.rowcount
            return result
        except Exception as error:
            entry["sqlstate"] = getattr(error, "sqlstate", None)
            raise

    def _record_rows(self, rows):
        if self._current is not None:
            self._current["rows"] = safe(rows)
            self._current["rowcount"] = len(rows)

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            self._record_rows([])
        else:
            self._record_rows([row])
        return row

    def fetchall(self):
        rows = self._cursor.fetchall()
        self._record_rows(rows)
        return rows

    def close(self):
        return self._cursor.close()

    def __getattr__(self, name):
        return getattr(self._cursor, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class TraceConn:
    def __init__(self, raw, alias):
        self.raw = raw
        self.alias = alias
        self.autocommit = raw.autocommit
        self.trace = []

    def cursor(self):
        return TraceCursor(self.raw.cursor(), self.trace)

    def commit(self):
        entry = {"op": "commit", "outcome": "committed", "sqlstate": None}
        self.trace.append(entry)
        try:
            return self.raw.commit()
        except Exception as error:
            entry["outcome"] = "error"
            entry["sqlstate"] = getattr(error, "sqlstate", None)
            raise

    def rollback(self):
        entry = {"op": "rollback", "outcome": "rolled_back", "sqlstate": None}
        self.trace.append(entry)
        try:
            return self.raw.rollback()
        except Exception as error:
            entry["outcome"] = "error"
            entry["sqlstate"] = getattr(error, "sqlstate", None)
            raise

    def close(self):
        return self.raw.close()

    def __getattr__(self, name):
        return getattr(self.raw, name)


def safe(value):
    if is_dataclass(value) and not isinstance(value, type):
        return safe(asdict(value))
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else str(value)
    if isinstance(value, tuple):
        return [safe(item) for item in value]
    if isinstance(value, list):
        return [safe(item) for item in value]
    if isinstance(value, dict):
        return {str(k): safe(v) for k, v in value.items()}
    if isinstance(value, memoryview):
        return bytes(value).hex()
    return value


def record(name, passed, detail):
    CHECKS.append({"name": name, "pass": bool(passed), "detail": safe(detail)})


def check(name, fn):
    try:
        detail = fn()
    except Exception as error:
        record(name, False, {"error": type(error).__name__,
                             "sqlstate": getattr(error, "sqlstate", None),
                             "at": traceback.format_exc().splitlines()[-4:]})
        return None
    record(name, True, detail)
    return detail


def connect(user, password, db, autocommit=False):
    return psycopg.connect(
        host=HOST, port=PORT, user=user, password=password, dbname=db,
        autocommit=autocommit,
        options="-c statement_timeout=15000 -c lock_timeout=10000")


def admin_connect(db="postgres"):
    return connect(ADMIN_USER, ADMIN_PASSWORD, db, autocommit=True)


def psql(db, role, path):
    env = dict(os.environ, PGPASSWORD=ROLES[role], PGDATABASE=db)
    return subprocess.run(
        ["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", HOST,
         "-p", str(PORT), "-U", role, "-d", db, "-f", str(path)],
        env=env, text=True, capture_output=True)


def setup():
    with admin_connect() as conn:
        existing = {r[0] for r in conn.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)",
            (list(ROLES),)).fetchall()}
        for name, password in ROLES.items():
            if name not in existing:
                conn.execute(sql.SQL("""
                    CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER
                    NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
                """).format(sql.Identifier(name), sql.Literal(password)))
        for db in DBS.values():
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(db)))
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(
                sql.Identifier(db)))
    for db in DBS.values():
        result = psql(db, "snapshot_owner", UP)
        if result.returncode:
            raise AssertionError(result.stderr[-500:])
        with connect("snapshot_seed", ROLES["snapshot_seed"], db) as conn:
            for tenant, rows in {
                "Lale": [("operating", DEC, "USD", 100), ("ads", DEC, "USD", 0),
                         ("operating", JAN, "USD", 100)],
                "Çam": [("operating", DEC, "USD", 100), ("ads", DEC, "USD", 0)],
            }.items():
                with conn.transaction():
                    conn.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))
                    conn.execute("INSERT INTO snapshot_v1.tenant VALUES (%s)", (tenant,))
                    for kind, period, currency, cap in rows:
                        conn.execute(
                            "INSERT INTO snapshot_v1.budget "
                            "(tenant_id,kind,period_start,currency,cap) "
                            "VALUES (%s,%s,%s,%s,%s)",
                            (tenant, kind, period, currency, cap))


def open_budget(db, alias):
    return TraceConn(connect("budget_fixture", ROLES["budget_fixture"], db), alias)


def slice_trace(trace, start):
    return trace[start:]


def run_reserve(db, tenant, request, alias="writer"):
    conn = open_budget(db, alias)
    try:
        start = len(conn.trace)
        decision = reserve(conn, tenant, request, enabled=True)
        return decision, slice_trace(conn.trace, start)
    finally:
        conn.close()


def run_unknown(db, tenant, request, alias="writer"):
    conn = open_budget(db, alias)
    try:
        start = len(conn.trace)
        decision = mark_unknown(conn, tenant, request)
        return decision, slice_trace(conn.trace, start)
    finally:
        conn.close()


def inventory(db, tenant):
    with connect("budget_fixture", ROLES["budget_fixture"], db) as conn:
        try:
            if tenant is not None:
                conn.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))
            rows = conn.execute("""
                SELECT r.tenant_id AS reservation_tenant,
                       r.request_key AS reservation_label,
                       r.kind, r.period_start, r.currency, r.amount,
                       o.tenant_id AS event_tenant,
                       o.request_key AS event_label, o.state
                FROM snapshot_v1.reservation r
                FULL JOIN snapshot_v1.outbox o
                  ON (r.tenant_id,r.request_key) = (o.tenant_id,o.request_key)
                ORDER BY r.tenant_id, r.request_key, o.tenant_id, o.request_key
            """).fetchall()
        finally:
            conn.rollback()
    return safe(rows)


def committed_state(db, tenant):
    with connect("budget_fixture", ROLES["budget_fixture"], db) as conn:
        try:
            conn.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))
            rows = conn.execute("""
                SELECT b.tenant_id, b.kind, b.period_start, b.currency,
                       b.cap, b.settled, b.held,
                       b.cap - b.settled - b.held AS available,
                       coalesce(sum(r.amount), 0) AS reserved,
                       count(r.request_key) AS pairs_expected,
                       count(o.request_key) AS events,
                       count(*) FILTER (WHERE o.state = 'HELD') AS held_events,
                       count(*) FILTER (WHERE o.state = 'UNKNOWN_EXTERNAL') AS ambiguous_events
                FROM snapshot_v1.budget b
                LEFT JOIN snapshot_v1.reservation r
                  ON (r.tenant_id,r.kind,r.period_start,r.currency) =
                     (b.tenant_id,b.kind,b.period_start,b.currency)
                LEFT JOIN snapshot_v1.outbox o
                  ON (o.tenant_id,o.request_key) = (r.tenant_id,r.request_key)
                WHERE b.tenant_id = %s
                GROUP BY b.tenant_id, b.kind, b.period_start, b.currency, b.cap, b.settled, b.held
                ORDER BY b.tenant_id, b.kind, b.period_start, b.currency
            """, (tenant,)).fetchall()
        finally:
            conn.rollback()
    return safe(rows)


def verbs(trace):
    return [entry.get("verb") for entry in trace if entry.get("op") == "execute"]


def dml(trace):
    return [entry for entry in trace if entry.get("verb") in ("UPDATE", "INSERT")]


def lookup_rows(trace):
    return [entry.get("rows") for entry in trace
            if entry.get("op") == "execute"
            and entry.get("query", "").startswith("SELECT r.kind")]


def budget_rows_trace(trace):
    return [entry.get("rows") for entry in trace
            if entry.get("op") == "execute"
            and "FROM snapshot_v1.budget" in entry.get("query", "")
            and "FOR UPDATE" in entry.get("query", "")]


class Paused:
    def __init__(self, inner, pending, release):
        self.inner = inner
        self.pending = pending
        self.release = release

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def commit(self):
        self.pending.set()
        if not self.release.wait(12):
            raise TimeoutError("paused winner release timeout")
        return self.inner.commit()


class AbortBeforeCommit:
    def __init__(self, inner):
        self.inner = inner
        self.pending_observation = None

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def commit(self):
        with self.inner.cursor() as cur:
            cur.execute("""
                SELECT held FROM snapshot_v1.budget
                WHERE tenant_id='Lale' AND kind='operating'
                  AND period_start=%s AND currency='USD'
            """, (JAN,))
            held = cur.fetchone()
            cur.execute("""
                SELECT count(*) FROM snapshot_v1.reservation
                WHERE tenant_id='Lale' AND request_key='D'
            """)
            reservations = cur.fetchone()
            cur.execute("""
                SELECT count(*) FROM snapshot_v1.outbox
                WHERE tenant_id='Lale' AND request_key='D'
            """)
            events = cur.fetchone()
            self.pending_observation = safe({
                "held": held[0] if held else None,
                "reservation_count": reservations[0],
                "event_count": events[0],
            })
        raise RuntimeError("synthetic explicit rollback before commit")


def run_variant(label, db):
    result = {"variant": label, "db": db}
    expected_cam = "A" if label == "A" else "B"

    def race():
        a, b = open_budget(db, "A"), open_budget(db, "B")
        observer = connect("budget_fixture", ROLES["budget_fixture"], db, autocommit=True)
        pending, release = Event(), Event()
        paused = Paused(a, pending, release)
        observed = {"blocked": False, "wait_checks": []}
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                winner_future = pool.submit(reserve, paused, "Lale", A, enabled=True)
                try:
                    if not pending.wait(10):
                        raise AssertionError("winner did not reach pre-commit pause")
                    waiter_future = pool.submit(reserve, b, "Lale", B, enabled=True)
                    deadline = time.monotonic() + 10
                    while True:
                        row = observer.execute(
                            "SELECT %s = ANY(pg_blocking_pids(%s)), "
                            "(SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s), "
                            "(SELECT state FROM pg_stat_activity WHERE pid=%s)",
                            (a.info.backend_pid, b.info.backend_pid,
                             b.info.backend_pid, b.info.backend_pid)).fetchone()
                        observed["wait_checks"].append(safe(row))
                        if row and row[0] is True:
                            observed["blocked"] = True
                            observed["waiter_done_before_release"] = waiter_future.done()
                            if waiter_future.done():
                                raise AssertionError("waiter completed before release")
                            break
                        if waiter_future.done():
                            raise AssertionError("waiter completed without observed lock wait")
                        if time.monotonic() > deadline:
                            raise AssertionError("lock wait observation timeout")
                        release.wait(0.02)
                finally:
                    release.set()
                winner = winner_future.result(12)
                waiter = waiter_future.result(12)
            start_a = len(a.trace)  # not used: slice from beginning after commit
            trace_a = list(a.trace)
            trace_b = list(b.trace)
            del start_a
        finally:
            observer.close()
            a.close()
            b.close()
        ok = (observed["blocked"] is True
              and observed.get("waiter_done_before_release") is False
              and winner == Decision("reserved", "HELD")
              and waiter == Decision("limit"))
        result["race"] = {"pass": ok, "observed": observed,
                          "winner": safe(winner), "waiter": safe(waiter),
                          "trace_A": trace_a, "trace_B": trace_b}
        return result["race"]

    def ambiguity_conflicts():
        marked, trace_mark = run_unknown(db, "Lale", A, "Lale-mark")
        replay, trace_replay = run_reserve(db, "Lale", A, "Lale-replay")
        c39, trace_39 = run_reserve(db, "Lale", replace(A, amount=39), "Lale-39")
        c40, trace_40 = run_reserve(db, "Lale", replace(A, amount=40), "Lale-40")
        cfresh, trace_c = run_reserve(db, "Lale", C, "Lale-C")
        ad, trace_ad = run_reserve(db, "Lale", AD, "Lale-ad")
        inv = inventory(db, "Lale")
        # Explicit assertions on the required ad and replay attempt traces.
        ad_update = [e for e in trace_ad if e.get("verb") == "UPDATE"]
        replay_lookups = lookup_rows(trace_replay)
        mark_updates = [e for e in trace_mark if e.get("verb") == "UPDATE"]
        ok = (marked == Decision("marked", "UNKNOWN_EXTERNAL")
              and replay == Decision("replay", "UNKNOWN_EXTERNAL")
              and c39 == Decision("conflict") and c40 == Decision("conflict")
              and cfresh == Decision("limit") and ad == Decision("limit")
              and len(inv) == 1 and inv[0][-1] == "UNKNOWN_EXTERNAL"
              and len(mark_updates) == 1 and mark_updates[0]["rowcount"] == 1
              and "outbox" in mark_updates[0]["query"]
              and not any(e.get("verb") == "INSERT" for e in trace_mark)
              and dml(trace_replay) == []
              and dml(trace_39) == [] and dml(trace_40) == []
              and len(ad_update) == 1 and ad_update[0]["rowcount"] == 0
              and not any(e.get("verb") == "INSERT" for e in trace_ad)
              and len(replay_lookups) == 1
              and replay_lookups[0][0][-1] == "UNKNOWN_EXTERNAL")
        # A guard update on cap-zero ad must be observed as one zero-row UPDATE.
        # Keep the raw failed-ad trace sublist for D03; also record C trace.
        result["ambiguity"] = {"pass": ok, "marked": safe(marked),
                               "replay": safe(replay), "conflict_39": safe(c39),
                               "conflict_40": safe(c40), "fresh_C": safe(cfresh),
                               "ad": safe(ad), "inventory": inv,
                               "trace_marked": trace_mark,
                               "trace_replay": trace_replay,
                               "trace_39": trace_39, "trace_40": trace_40,
                               "trace_C": trace_c, "trace_ad": trace_ad}
        return result["ambiguity"]

    def tenant_replays():
        winner_req = A if label == "A" else B
        cam_winner, trace_cam_win = run_reserve(db, "Çam", winner_req, "Çam-winner")
        lale_replay, trace_lale = run_reserve(db, "Lale", A, "Lale-after-Çam")
        cam_replay, trace_cam_rep = run_reserve(db, "Çam", winner_req, "Çam-replay")
        cam_fresh_trace = None
        cam_fresh = None
        if label == "B":
            cam_fresh, cam_fresh_trace = run_reserve(db, "Çam", A, "Çam-A-denial")
        inv_lale = inventory(db, "Lale")
        inv_cam = inventory(db, "Çam")
        budget_lale = committed_state(db, "Lale")
        budget_cam = committed_state(db, "Çam")
        lale_lookup = lookup_rows(trace_lale)
        cam_lookup = lookup_rows(trace_cam_rep)
        ok = (cam_winner == Decision("reserved", "HELD")
              and lale_replay == Decision("replay", "UNKNOWN_EXTERNAL")
              and cam_replay == Decision("replay", "HELD")
              and dml(trace_lale) == [] and dml(trace_cam_rep) == []
              and len(lale_lookup) == 1
              and lale_lookup[0][0][-1] == "UNKNOWN_EXTERNAL"
              and len(cam_lookup) == 1
              and cam_lookup[0][0][-1] == "HELD")
        if label == "B":
            f_update = [e for e in cam_fresh_trace if e.get("verb") == "UPDATE"]
            ok = (ok and cam_fresh == Decision("limit")
                  and len(f_update) == 1 and f_update[0]["rowcount"] == 0
                  and not any(e.get("verb") == "INSERT" for e in cam_fresh_trace))
        # Balances and one event per tenant survive replays.
        lale_dec = [r for r in budget_lale if r[1] == "operating" and r[2] == "2026-12-01"]
        cam_dec = [r for r in budget_cam if r[1] == "operating" and r[2] == "2026-12-01"]
        ok = (ok and len(lale_dec) == 1 and len(cam_dec) == 1
              and lale_dec[0][4:13] == [100, 0, 60, 40, 60, 1, 1, 0, 1]
              and cam_dec[0][4:13] == [100, 0, 60, 40, 60, 1, 1, 1, 0])
        result["tenant_replays"] = {
            "pass": ok, "cam_winner": safe(cam_winner),
            "cam_winner_trace": trace_cam_win,
            "lale_replay": safe(lale_replay), "trace_lale_replay": trace_lale,
            "cam_replay": safe(cam_replay), "trace_cam_replay": trace_cam_rep,
            "cam_fresh_denial": safe(cam_fresh),
            "trace_cam_fresh_denial": cam_fresh_trace,
            "inventory_Lale": inv_lale, "inventory_Çam": inv_cam,
            "state_Lale": budget_lale, "state_Çam": budget_cam,
        }
        return result["tenant_replays"]

    def fresh_period_and_inventories():
        # Fresh period A/60 conflicts against the original-period A pair.
        conflict_req = replace(A, period=JAN)
        conflict, trace_conflict = run_reserve(db, "Lale", conflict_req, "Lale-Jan-A")
        jan_before = committed_state(db, "Lale")

        checkpoints = {}
        def capture(name):
            inventories = {
                "Lale": inventory(db, "Lale"),
                "Çam": inventory(db, "Çam"),
                "unbound": inventory(db, None),
            }
            states = {"Lale": committed_state(db, "Lale"),
                      "Çam": committed_state(db, "Çam")}
            checkpoints[name] = {"inventories": inventories, "states": states}
            return inventories, states

        capture("before_D")
        # Explicit rollback: update, reservation and event each affect one row.
        conn = open_budget(db, "Lale-D-abort")
        abort = AbortBeforeCommit(conn)
        start = len(conn.trace)
        aborted = False
        pending = None
        try:
            try:
                reserve(abort, "Lale", replace(A, key="D", period=JAN), enabled=True)
            except StorageError:
                aborted = True
            pending = abort.pending_observation
            trace_abort = slice_trace(conn.trace, start)
        finally:
            conn.close()
        after_rollback = capture("after_rollback")

        # Deferred rejection: omit outbox insert and let commit fail 23503.
        conn = open_budget(db, "Lale-D-omit")
        start = len(conn.trace)
        pending_omit = None
        commit_sqlstate = None
        try:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cur.execute("SELECT set_config('smarton.tenant', %s, true)", ("Lale",))
                cur.execute("""
                    SELECT current_setting('transaction_isolation'),
                           nullif(current_setting('smarton.tenant', true), '')
                """)
                context = cur.fetchall()
                cur.execute("""
                    UPDATE snapshot_v1.budget SET held = held + %s
                    WHERE (tenant_id,kind,period_start,currency)=(%s,%s,%s,%s)
                      AND %s > 0 AND %s <= cap - settled - held
                    RETURNING cap, settled, held
                """, (60, "Lale", "operating", JAN, "USD", 60, 60))
                update_rows = cur.fetchall()
                cur.execute("""
                    INSERT INTO snapshot_v1.reservation
                    (tenant_id,request_key,kind,period_start,currency,amount)
                    VALUES (%s,%s,%s,%s,%s,%s) RETURNING request_key, amount
                """, ("Lale", "D", "operating", JAN, "USD", 60))
                reservation_rows = cur.fetchall()
                cur.execute("""
                    SELECT (SELECT held FROM snapshot_v1.budget
                            WHERE tenant_id='Lale' AND kind='operating'
                              AND period_start=%s AND currency='USD'),
                           (SELECT count(*) FROM snapshot_v1.reservation
                            WHERE tenant_id='Lale' AND request_key='D'),
                           (SELECT count(*) FROM snapshot_v1.outbox
                            WHERE tenant_id='Lale' AND request_key='D')
                """, (JAN,))
                pending_omit = safe(cur.fetchall())
            try:
                conn.commit()
            except psycopg.Error as error:
                commit_sqlstate = getattr(error, "sqlstate", None)
                try:
                    conn.rollback()
                except Exception:
                    pass
            trace_omit = slice_trace(conn.trace, start)
        finally:
            conn.close()
        after_rejected = capture("after_rejected_commit")

        expected_lale = [[
            "Lale", "A", "operating", "2026-12-01", "USD", 60,
            "Lale", "A", "UNKNOWN_EXTERNAL"]]
        cam_key = "A" if label == "A" else "B"
        expected_cam = [[
            "Çam", cam_key, "operating", "2026-12-01", "USD", 60,
            "Çam", cam_key, "HELD"]]
        inventories_ok = (
            len(checkpoints) == 3
            and all(cp["inventories"]["Lale"] == expected_lale
                    and cp["inventories"]["Çam"] == expected_cam
                    and cp["inventories"]["unbound"] == []
                    for cp in checkpoints.values())
            and sum(len(cp["inventories"]) for cp in checkpoints.values()) == 9
        )
        state_ok = True
        for cp in checkpoints.values():
            for tenant in ("Lale", "Çam"):
                for row in cp["states"][tenant]:
                    if row[6] != row[8] or row[9] != row[10]:
                        state_ok = False
        abort_updates = [e for e in trace_abort if e.get("verb") in ("UPDATE", "INSERT")]
        jan_after_rollback = [r for r in after_rollback[1]["Lale"]
                              if r[1] == "operating" and r[2] == "2027-01-01"]
        jan_after_rejected = [r for r in after_rejected[1]["Lale"]
                              if r[1] == "operating" and r[2] == "2027-01-01"]
        ok = (conflict == Decision("conflict")
              and dml(trace_conflict) == []
              and aborted is True
              and pending == {"held": 60, "reservation_count": 1, "event_count": 1}
              and len(abort_updates) == 3
              and all(e.get("rowcount") == 1 for e in abort_updates)
              and commit_sqlstate == "23503"
              and pending_omit == [[60, 1, 0]]
              and inventories_ok and state_ok
              and len(jan_after_rollback) == 1
              and jan_after_rollback[0][4:9] == [100, 0, 0, 100, 0]
              and len(jan_after_rejected) == 1
              and jan_after_rejected[0][4:9] == [100, 0, 0, 100, 0])
        result["fresh_period"] = {
            "pass": ok,
            "conflict": safe(conflict), "trace_conflict": trace_conflict,
            "jan_state_before_D": jan_before,
            "rollback": {"aborted": aborted, "pending": pending,
                         "trace": trace_abort},
            "deferred_rejection": {
                "update_rows": safe(update_rows),
                "reservation_rows": safe(reservation_rows),
                "pending": pending_omit,
                "commit_sqlstate": commit_sqlstate,
                "trace": trace_omit,
            },
            "checkpoints": checkpoints,
            "inventories_ok": inventories_ok,
            "state_ok": state_ok,
        }
        return result["fresh_period"]

    for name, fn in [("t36_race", race),
                     ("t36_ambiguity_conflicts_ads", ambiguity_conflicts),
                     ("t36_tenant_replays", tenant_replays),
                     ("t36_fresh_period_aborts_inventories", fresh_period_and_inventories)]:
        def wrapper(fn=fn, name=name):
            detail = fn()
            if not detail.get("pass"):
                raise AssertionError(f"{name} failed: {json.dumps(detail, ensure_ascii=False)[:1200]}")
            return {"pass": True, "variant": label}
        check(f"{name}_{label}", wrapper)
    EVIDENCE["variants"][label] = result


def main():
    setup()
    check("t36_seed_fixtures", lambda: {
        "databases": DBS,
        "Lale_state": committed_state(DBS["A"], "Lale"),
        "Çam_state": committed_state(DBS["A"], "Çam"),
    })
    run_variant("A", DBS["A"])
    run_variant("B", DBS["B"])
    failures = [c["name"] for c in CHECKS if not c["pass"]]
    with admin_connect() as conn:
        version = conn.execute("SELECT version()").fetchone()[0]
    evidence = {
        "kind": "smarton-w07-t36-postgres-evidence-v1",
        "candidate": os.environ.get("PR_CANDIDATE", ""),
        "workflow_revision": os.environ.get("WORKFLOW_SHA", ""),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "job": os.environ.get("GITHUB_JOB", ""),
        "source_pins": {
            "internal/budget/postgres.py": "1d013cbd875f93ede97d10dc0aa1218ae22f6ab0",
            "internal/db/002_snapshot_v1_up.sql": "f6c97f30ba2b3aae88c04cb6f768026abe904fe5",
        },
        "postgres_version": version,
        "psycopg_version": getattr(psycopg, "__version__", "unknown"),
        "checks": CHECKS,
        "variants": EVIDENCE["variants"],
        "passed": sum(c["pass"] for c in CHECKS),
        "failed": failures,
    }
    Path("w07-t36-evidence.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    print(json.dumps({k: evidence[k] for k in
                      ("candidate", "workflow_revision", "run_id", "job",
                       "passed", "failed")}, sort_keys=True))
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
