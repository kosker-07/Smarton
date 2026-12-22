"""Disposable PostgreSQL + actual localhost HTTP read boundary.

Identity entries are synthetic trusted server-side fixtures, not real login.
Queue is intentionally unready/deny (never a fake successful write).
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import sys
from threading import Thread
from urllib.parse import quote
from wsgiref.simple_server import make_server, WSGIRequestHandler

import psycopg
# -I intentionally excludes the script directory; add only our pinned harness.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.auth.postgres import PostgresSnapshotReader
from internal.contracts.http_boundary import HttpBoundary
from internal.contracts.service import Context, Service, Submission

A = "synthetic-local-session-A-0000"
B = "synthetic-local-session-B-0000"
R = "synthetic-local-session-R-0000"
K = "synthetic-local-session-K-0000"
MFA = "synthetic-local-session-M-0000"
PATH = "/v1/snapshots/" + quote("özet") + "/versions/1"
ORIGIN = "https://panel.example.invalid"


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


def digest(token):
    return hashlib.sha256(token.encode()).digest()


def main():
    pg.ensure_roles_and_database()
    pg.apply_up()
    pg.apply_revocation_up()
    pg.seed()
    events = []
    clock = [199]
    reader = PostgresSnapshotReader(lambda: pg.connect("snapshot_reader", pg.ROLES["snapshot_reader"]),
                                    clock=lambda: clock[0])
    sessions = {
        digest(A): Context("Lale","Okur",True,True),
        digest(B): Context("Çam","Okur",True,False),
        digest(R): Context("İptal","Okur",True,False),
        digest(K): Context("Kuzey","Okur",True,False),
        digest(MFA): Context("Lale","Okur",False,True),
    }
    def submit(context, key):
        events.append("submit_denied")
        return Submission.DENIED
    service = Service.from_reader(reader, submit=submit, queue_ready=lambda:False)
    boundary = HttpBoundary(service, lambda token: sessions.get(digest(token)), ORIGIN)
    with make_server("127.0.0.1", 0, boundary, handler_class=Quiet) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def request(method, path, token=None, extra=None, body=None):
            headers = dict(extra or {})
            if token:
                headers["Authorization"] = "Bearer " + token
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                connection.request(method, path, body=body, headers=headers)
                result=connection.getresponse()
                assert result.getheader("Cache-Control") == "no-store"
                return result.status, json.loads(result.read())
            finally:
                connection.close()
        checks=[]
        def expect(name, actual, expected):
            if actual != expected:
                # fixed identifier; never response contents/credentials
                raise AssertionError(name)
            checks.append(name)
        try:
            expect("reader_live", reader.ready(), True)
            expect("lale_read", request("GET", PATH, A), (200,{"name":"özet","version":1,"total":12}))
            expect("cam_read", request("GET", PATH, B), (200,{"name":"özet","version":1,"total":37}))
            expect("lale_invisible_cam_version", request("GET","/v1/snapshots/"+quote("yalnız")+"/versions/1", A), (404,{}))
            expect("no_session", request("GET",PATH), (401,{}))
            expect("unverified_mfa", request("GET",PATH,MFA), (403,{}))
            expect("identity_header", request("GET",PATH,A,{"X-Tenant":"Çam".encode("utf-8").decode("latin-1")}), (400,{}))
            expect("tenant_query", request("GET",PATH+"?tenant=Cam",A), (400,{}))
            expect("queue_not_ready", request("GET","/ready"), (503,{}))
            expect("health",request("GET","/health"),(200,{"status":"OK"}))
            expect("queue_denied",request("POST","/v1/jobs",A,body=b'{"kind":"strategy_draft","request_key":"fixture"}'),(403,{}))
            expect("no_commit_claim", events, ["submit_denied"])
            # The revoker is a least-privilege fixture login, never a reader
            # or an administrator masquerading as an app request.
            with pg.connect("snapshot_revoke", pg.ROLES["snapshot_revoke"]) as conn:
                with conn.transaction():
                    expect("revoker_restricted_role", conn.execute("SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole FROM pg_roles WHERE rolname=current_user").fetchone(),(True,))
                    expect("revoker_without_tenant", conn.execute(
                        "UPDATE snapshot_v1.read_grant SET active=false WHERE tenant_id=%s", ("Çam",)).rowcount,0)
                with conn.transaction():
                    pg.bind(conn,"Lale")
                    expect("revoker_cross_tenant", conn.execute(
                        "UPDATE snapshot_v1.read_grant SET active=false WHERE tenant_id=%s", ("Çam",)).rowcount,0)
            for label, statement in [
                ("revoker_cannot_keep_active","UPDATE snapshot_v1.read_grant SET active=true WHERE tenant_id='Lale'"),
                ("revoker_cannot_change_scope","UPDATE snapshot_v1.read_grant SET scopes=ARRAY['snapshot:read'] WHERE tenant_id='Lale'"),
            ]:
                try:
                    with pg.connect("snapshot_revoke", pg.ROLES["snapshot_revoke"]) as conn:
                        pg.bind(conn,"Lale")
                        conn.execute(statement)
                except psycopg.Error as e:
                    expect(label,e.sqlstate,"42501")
                else:
                    raise AssertionError(label)
            expect("grant_before_revoke", request("GET",PATH,R)[0],200)
            pg.revoke_execute("İptal", "UPDATE snapshot_v1.read_grant SET active=false "
                              "WHERE tenant_id=%s AND subject=%s AND source_ref=%s RETURNING active", ("İptal","Okur","özet"))
            checks.append("scoped_fixture_revocation")
            with pg.connect("snapshot_revoke", pg.ROLES["snapshot_revoke"]) as revoker:
                with revoker.transaction():
                    pg.bind(revoker,"İptal")
                    expect("revoked_state_readback",revoker.execute(
                        "SELECT active FROM snapshot_v1.read_grant WHERE tenant_id=%s AND subject=%s AND source_ref=%s",
                        ("İptal","Okur","özet")).fetchall(),[(False,)])
                    expect("reactivation_rejected",revoker.execute(
                        "UPDATE snapshot_v1.read_grant SET active=true WHERE tenant_id=%s AND subject=%s AND source_ref=%s",
                        ("İptal","Okur","özet")).rowcount,0)
            expect("grant_revoked",request("GET",PATH,R),(403,{}))
            expect("grant_before_expiry",request("GET",PATH,K)[0],200)
            clock[0]=200
            expect("grant_at_expiry",request("GET",PATH,K),(403,{}))
            expect("session_before_revoke",request("GET",PATH,A)[0],200)
            del sessions[digest(A)]
            expect("session_after_revoke",request("GET",PATH,A),(401,{}))
            expect("other_tenant_unaffected",request("GET",PATH,B)[1]["total"],37)
            expect("no_grant_no_data",request("GET",PATH,R),(403,{}))
            down = pg.ROOT / "internal/db/003_snapshot_revocation_down.sql"
            expect("down_migration",pg.psql("snapshot_owner",pg.DB,down).returncode,0)
            expect("down_preserves_revoked_access",request("GET",PATH,R),(403,{}))
            try:
                with pg.connect("snapshot_revoke", pg.ROLES["snapshot_revoke"]) as conn:
                    pg.bind(conn,"Lale")
                    conn.execute("SELECT active FROM snapshot_v1.read_grant")
            except psycopg.Error as e:
                expect("down_revokes_privileges",e.sqlstate,"42501")
            else:
                raise AssertionError("down_revokes_privileges")
            pg.apply_revocation_up()
            expect("reapply_preserves_revoked_access",request("GET",PATH,R),(403,{}))
        finally:
            server.shutdown()
            thread.join(timeout=3)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),
                      "failed":[],"checks":checks},sort_keys=True))


if __name__ == "__main__":
    main()
