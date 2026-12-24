"""Real localhost HTTP through WSGI; no external customer identity or provider."""
import hashlib
import http.client
import json
from threading import Thread
import unittest
from urllib.parse import quote
from wsgiref.simple_server import make_server, WSGIRequestHandler

from internal.contracts.http_boundary import HttpBoundary
from internal.contracts.service import Context, Response, Service, Submission

A = "synthetic-fixture-token-A-0000"
B = "synthetic-fixture-token-B-0000"
EXP = "synthetic-fixture-token-X-0000"
MFA = "synthetic-fixture-token-M-0000"
ORIGIN = "https://panel.example.invalid"
SNAPSHOT = "/v1/snapshots/" + quote("özet") + "/versions/1"


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


class HttpFixture(unittest.TestCase):
    def setUp(self):
        self.trace = []
        self.sessions = {
            hashlib.sha256(A.encode()).digest(): Context("Lale", "okur", True, True),
            hashlib.sha256(B.encode()).digest(): Context("Çam", "okur", True, False),
            hashlib.sha256(MFA.encode()).digest(): Context("Lale", "okur", False, True),
        }
        self.broker_ready = True
        self.auth_error = False
        service = Service(read=self.read, submit=self.submit,
                          reader_ready=lambda: True, queue_ready=lambda: self.broker_ready)
        boundary = HttpBoundary(service, self.verify, ORIGIN)
        self.server = make_server("127.0.0.1", 0, boundary, handler_class=Quiet)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.finish)

    def finish(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def verify(self, token):
        if self.auth_error:
            raise RuntimeError("fixture private failure")
        return self.sessions.get(hashlib.sha256(token.encode()).digest())

    def read(self, context, name, version):
        self.trace.append(("read", context.tenant))
        return Response(200, dict(name=name, version=version,
                                  total={"Lale": 12, "Çam": 37}[context.tenant]))

    def submit(self, context, key):
        self.trace.append(("submit", context.tenant, key))
        return Submission.COMMITTED

    def request(self, method, path, token=None, headers=None, body=None):
        hdr = dict(headers or {})
        if token:
            hdr["Authorization"] = "Bearer " + token
        if body is not None and "Content-Type" not in hdr:
            hdr["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=hdr)
            res = conn.getresponse()
            self.assertEqual(res.getheader("Cache-Control"), "no-store")
            self.assertEqual(res.getheader("X-Content-Type-Options"), "nosniff")
            self.assertIsNone(res.getheader("Set-Cookie"))
            self.assertIsNone(res.getheader("Access-Control-Allow-Origin"))
            return res.status, json.loads(res.read())
        finally:
            conn.close()

    def test_tenant_session_authority(self):
        self.assertEqual(self.request("GET", SNAPSHOT, A)[1]["total"], 12)
        self.assertEqual(self.request("GET", SNAPSHOT, B)[1]["total"], 37)
        self.assertEqual(self.trace, [("read", "Lale"), ("read", "Çam")])

    def test_unauthenticated_denied(self):
        self.assertEqual(self.request("GET", SNAPSHOT)[0], 401)
        self.assertEqual(self.trace, [])

    def test_expired_unknown_session(self):
        self.assertEqual(self.request("GET", SNAPSHOT, EXP)[0], 401)
        self.assertEqual(self.trace, [])

    def test_revocation_rechecked(self):
        self.assertEqual(self.request("GET", SNAPSHOT, A)[0], 200)
        del self.sessions[hashlib.sha256(A.encode()).digest()]
        self.assertEqual(self.request("GET", SNAPSHOT, A)[0], 401)
        self.assertEqual(self.trace, [("read", "Lale")])

    def test_mfa_denied(self):
        self.assertEqual(self.request("GET", SNAPSHOT, MFA)[0], 403)
        self.assertEqual(self.trace, [])

    def test_identity_headers_denied(self):
        for field in ("X-Tenant", "X-Subject", "X-MFA", "X-Can-Submit", "X-Forwarded-User"):
            with self.subTest(field=field):
                self.assertEqual(self.request("GET", SNAPSHOT, A, {field:"forged"})[0], 400)
        self.assertEqual(self.trace, [])

    def test_query_tenant_denied(self):
        self.assertEqual(self.request("GET", SNAPSHOT+"?tenant=Cam", A)[0], 400)
        self.assertEqual(self.trace, [])

    def test_origin_denied(self):
        self.assertEqual(self.request("GET", SNAPSHOT, A, {"Origin":"https://other.invalid"})[0], 403)

    def test_origin_expected(self):
        self.assertEqual(self.request("GET", SNAPSHOT, A, {"Origin":ORIGIN})[0], 200)

    def test_cookie_not_authentication(self):
        self.assertEqual(self.request("GET", SNAPSHOT, headers={"Cookie":"session="+A})[0], 401)

    def test_server_verification_failure_sanitized(self):
        self.auth_error = True
        self.assertEqual(self.request("GET", SNAPSHOT, A), (503, {}))

    def test_readiness_real_service_boundary(self):
        self.assertEqual(self.request("GET", "/ready"), (200, {"status":"READY"}))
        self.broker_ready = False
        self.assertEqual(self.request("GET", "/ready"), (503, {}))
        self.assertEqual(self.request("GET", "/health"), (200, {"status":"OK"}))
        self.assertEqual(self.trace, [])

    def test_job_role_permission(self):
        jsonbody=b'{"kind":"strategy_draft","request_key":"abc"}'
        self.assertEqual(self.request("POST", "/v1/jobs", B, body=jsonbody)[0], 403)
        self.assertEqual(self.request("POST", "/v1/jobs", A, body=jsonbody)[0], 202)
        self.assertEqual(self.trace, [("submit","Lale","abc")])

    def test_fake_identity_in_json_denied(self):
        self.assertEqual(self.request("POST", "/v1/jobs", A,
            body=b'{"kind":"strategy_draft","request_key":"abc","tenant":"Cam"}')[0], 400)
        self.assertEqual(self.trace, [])

    def test_duplicate_keys_denied(self):
        self.assertEqual(self.request("POST","/v1/jobs",A,
            body=b'{"kind":"strategy_draft","request_key":"a","request_key":"b"}')[0],400)
        self.assertEqual(self.trace, [])

    def test_nested_duplicate_denied(self):
        self.assertEqual(self.request("POST","/v1/jobs",A,
            body=b'{"x":{"a":1,"a":2}}')[0],400)

    def test_invalid_constant(self):
        self.assertEqual(self.request("POST","/v1/jobs",A,body=b'{"x":NaN}')[0],400)

    def test_large_body_rejected(self):
        self.assertEqual(self.request("POST","/v1/jobs",A,body=b"x"*17000)[0],400)

    def test_wrong_media_type(self):
        self.assertEqual(self.request("POST","/v1/jobs",A,{"Content-Type":"text/plain"},b"{}")[0],400)

    def test_get_body_denied(self):
        self.assertEqual(self.request("GET",SNAPSHOT,A,body=b"{}")[0],400)

    def test_unknown_route(self):
        self.assertEqual(self.request("GET","/unknown",A)[0],404)

    def test_non_utf8_path(self):
        self.assertEqual(self.request("GET","/v1/snapshots/%FF/versions/1",A)[0],400)

if __name__ == "__main__":
    unittest.main()
