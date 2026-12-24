"""Actual PostgreSQL ordering for customer strategy admission vs quarantine.

The source fixture is never quarantined or reopened. Each ordering uses a
separate disposable clone, the real runtime and canonical recovery_operator.
"""
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from queue import Queue
from threading import Event
from psycopg import sql

import w07_service_harness as pg
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest
from internal.runtime.customer_strategy_request import CustomerStrategyRequest

REQUESTER = "customer_strategy_requester"

@contextmanager
def cloned_fixture():
    if (os.getenv("SMARTON_055_DISPOSABLE_ONLY") != "yes" or
        pg.HOST != "127.0.0.1" or int(pg.PORT) != 55432 or
        pg.ADMIN_USER != "smarton_ci" or
        pg.ADMIN_PASSWORD != "shared_role_union_disposable_test_only" or
        pg.DB != "smarton_w07_service"):
        raise AssertionError("disposable PG16 fixture only")
    name = "smarton_strategy_race_" + secrets.token_hex(5)
    with pg.admin_connect() as control:
        control.execute(sql.SQL("CREATE DATABASE {} WITH TEMPLATE {} OWNER snapshot_owner").format(
            sql.Identifier(name), sql.Identifier(pg.DB)))
        try:
            control.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
            for role in (REQUESTER, "recovery_operator", "session_issuer", "session_resolver", "session_revoker"):
                control.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(name), sql.Identifier(role)))
            def connect(role):
                return pg.connect(role, pg.ROLES[role], db=name)
            def admin():
                return pg.connect(pg.ADMIN_USER, pg.ADMIN_PASSWORD, db=name)
            yield name, connect, admin
        finally:
            control.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))

def blocked_by(admin, waiting, blocking):
    # Poll the real lock graph, not a guessed sleep. Runtime has a 3-second lock timeout.
    end = time.monotonic() + 2
    with admin() as c:
        while time.monotonic() < end:
            if c.execute("SELECT %s = ANY(pg_blocking_pids(%s))", (blocking, waiting)).fetchone() == (True,):
                return True
            time.sleep(.01)
    return False

def run_case(tenant, subject, request_first, expect):
    with cloned_fixture() as (name, connect, admin):
        authority = PostgresSessionAuthority(
            lambda: connect("session_resolver"), lambda: connect("session_issuer"),
            lambda: connect("session_revoker"), expected_database=name)
        digest = _digest(authority.issue(VerifiedIdentity(tenant, subject, True)))
        request_pids, quarantine_pids = Queue(), Queue()
        quarantine_entered, quarantine_release = Event(), Event()
        key = secrets.token_hex(24)
        def factory():
            c = connect(REQUESTER)
            request_pids.put(c.info.backend_pid)
            return c
        api = CustomerStrategyRequest(factory, expected_database=name)
        def ask():
            return api.ask(digest, key).status
        def quarantine():
            with connect("recovery_operator") as c:
                c.execute("SET LOCAL statement_timeout='10s'")
                quarantine_pids.put(c.info.backend_pid)
                value = c.execute("SELECT snapshot_v1.quarantine_restored_database()").fetchone()
                quarantine_entered.set()
                if not quarantine_release.wait(10):
                    raise AssertionError("quarantine fixture release timeout")
                return value
        with admin() as c:
            expect("race_initial_open_" + str(request_first),
                   c.execute("SELECT state FROM snapshot_v1.recovery_control").fetchone(), ("OPEN",))
        with ThreadPoolExecutor(max_workers=2) as pool:
            if request_first:
                with admin() as holder:
                    holder.execute("SELECT 1 FROM snapshot_v1.queue_grant WHERE tenant_id=%s AND subject=%s FOR UPDATE",
                                   (tenant, subject))
                    try:
                        request = pool.submit(ask)
                        request_pid = request_pids.get(timeout=2)
                        expect("race_request_waits_for_grant", blocked_by(admin, request_pid, holder.info.backend_pid), True)
                        recover = pool.submit(quarantine)
                        recover_pid = quarantine_pids.get(timeout=2)
                        expect("race_quarantine_waits_for_request_recovery_lock", blocked_by(admin, recover_pid, request_pid), True)
                    finally:
                        holder.commit()
                        quarantine_release.set()
                expect("race_request_commits_before_quarantine", request.result(timeout=12), 202)
                expect("race_canonical_quarantine_commits_after_request", recover.result(timeout=12), (True,))
            else:
                recover = pool.submit(quarantine)
                recover_pid = quarantine_pids.get(timeout=2)
                try:
                    expect("race_quarantine_holds_exclusive_lock", quarantine_entered.wait(3), True)
                    request = pool.submit(ask)
                    request_pid = request_pids.get(timeout=2)
                    expect("race_request_waits_for_quarantine", blocked_by(admin, request_pid, recover_pid), True)
                finally:
                    quarantine_release.set()
                expect("race_canonical_quarantine_commits_first", recover.result(timeout=12), (True,))
                expect("race_request_denied_after_quarantine_commit", request.result(timeout=12), 401)
        with admin() as c:
            expect("race_quarantined_and_session_revoked_" + str(request_first),
                c.execute("""SELECT r.state, s.revoked_at IS NOT NULL
                    FROM snapshot_v1.recovery_control r CROSS JOIN snapshot_v1.customer_session s
                    WHERE s.token_digest=%s""", (digest,)).fetchone(), ("QUARANTINED", True))
            # A click is a wish: neither order leaves any queue work or event.
            actual = c.execute("""SELECT m.requested_at<=r.quarantined_at,
                    (SELECT count(*) FROM snapshot_v1.queue_job q WHERE q.request_key=m.request_key)
                FROM snapshot_v1.customer_strategy_request m
                CROSS JOIN snapshot_v1.recovery_control r
                WHERE m.tenant_id=%s AND m.subject=%s AND m.request_key=%s""",
                (tenant, subject, key)).fetchall()
            expect("race_no_post_quarantine_write_" + str(request_first), actual,
                   [(True, 0)] if request_first else [])
            expect("race_event_count_" + str(request_first),
                c.execute("SELECT count(*) FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s",
                          (tenant, subject, key)).fetchone(), (0,))
        expect("race_further_click_denied_" + str(request_first), api.ask(digest, secrets.token_hex(24)).status, 401)

def verify(tenant, subject, expect):
    run_case(tenant, subject, True, expect)
    run_case(tenant, subject, False, expect)
