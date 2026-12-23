"""Real HTTPS through nginx. Fictional tenants only; cookies are never printed."""
import http.client, json, socket, ssl, sys
from urllib.parse import quote
HOST = "smarton.4you-tech.com"; ORIGIN = "https://" + HOST
ctx = ssl.create_default_context(cafile="/tmp/ca.pem")
S = json.load(open("/tmp/sessions.json")); checks = 0
class C(http.client.HTTPSConnection):
    def connect(self):
        self.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 443), 10), server_hostname=HOST)
def req(method, path, who=None, tag=None, body=None, **extra):
    h = {k.replace("_", "-"): v for k, v in extra.items()}
    if who: h["Cookie"] = "__Host-smarton-browser-session=" + S[who]
    if tag: h["X-SMARTON-Session-View"] = tag
    if body: h["Content-Type"] = "application/json"
    c = C(HOST); c.request(method, path, body, h); r = c.getresponse(); data = r.read(); c.close()
    return r.status, json.loads(data) if data[:1] == b"{" else data
def expect(name, actual, wanted):
    global checks
    if actual != wanted: raise SystemExit(f"TENANT FAIL {name}: got {actual!r}")
    checks += 1; print("TENANT ok", name)
def tag(who):
    code, body = req("GET", "/v1/session/status", who); assert code == 200, code
    return body["viewTag"]
snap = lambda n: "/v1/snapshots/" + quote(n) + "/versions/1"
L, K = tag("Lale"), tag("Çam")
if sys.argv[1:] == ["after"]:
    expect("other tenant survives restart", req("GET", snap("özet"), "Çam", K), (200, {"name": "özet", "version": 1, "total": 37}))
    expect("isolation holds after restart", req("GET", snap("yalnız"), "Lale", L)[0], 404)
    csrf = dict(Origin=ORIGIN, X_SMARTON_CSRF="1", Sec_Fetch_Site="same-origin")
    expect("logout one tenant", req("POST", "/v1/session/logout", "Lale", L, **csrf)[0], 200)
    expect("logged-out tenant denied", req("GET", snap("özet"), "Lale", L)[0], 401)
    expect("other tenant unaffected", req("GET", snap("özet"), "Çam", K)[0], 200)
else:
    expect("no session denied", req("GET", snap("özet"))[0], 401)
    expect("own data tenant 1", req("GET", snap("özet"), "Lale", L), (200, {"name": "özet", "version": 1, "total": 12}))
    expect("same name other tenant", req("GET", snap("özet"), "Çam", K), (200, {"name": "özet", "version": 1, "total": 37}))
    expect("private item visible to owner", req("GET", snap("yalnız"), "Çam", K)[0], 200)
    expect("private item hidden like missing", req("GET", snap("yalnız"), "Lale", L), req("GET", snap("hiçyok"), "Lale", L))
    expect("private item hidden status", req("GET", snap("yalnız"), "Lale", L)[0], 404)
    expect("tenant 1 cookie with tenant 2 view tag", req("GET", snap("özet"), "Lale", K)[0], 409)
    expect("tenant header spoof", req("GET", snap("özet"), "Lale", L, X_Tenant="Cam")[0], 400)
    expect("bearer bypass", req("GET", snap("özet"), Authorization="Bearer " + S["Çam"])[0], 400)
    job = b'{"kind":"strategy_draft","request_key":"ops-fixture"}'
    csrf = dict(Origin=ORIGIN, X_SMARTON_CSRF="1", Sec_Fetch_Site="same-origin")
    expect("job without csrf", req("POST", "/v1/jobs", "Lale", L, job)[0], 403)
    expect("job foreign origin", req("POST", "/v1/jobs", "Lale", L, job, Origin="https://evil.invalid", X_SMARTON_CSRF="1")[0], 403)
    expect("job admitted", req("POST", "/v1/jobs", "Lale", L, job, **csrf)[0], 202)
    expect("job counted for tenant 1", req("GET", "/v1/jobs/status", "Lale", L)[1]["counts"]["planned"], 1)
    expect("job invisible to tenant 2", sum(req("GET", "/v1/jobs/status", "Çam", K)[1]["counts"].values()), 0)
print("TENANT PASSED", checks)
