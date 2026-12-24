"""Inside the exact customer container: real session and browser binding for two fictional tenants."""
import json, sys
sys.path.insert(0, "/deployment")
import psycopg
from entry import conn, secret, SECRET_ROOT
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest
def f(role): return lambda: psycopg.connect(**conn(role, secret(SECRET_ROOT / role)))
a = PostgresSessionAuthority(f("session_resolver"), f("session_issuer"), f("session_revoker"), expected_database="smarton")
g = BrowserGenerations(f("browser_session_runtime"), expected_database="smarton")
out = {}
for tenant in ("Lale", "Çam"):
    b = g.bootstrap(); p = g.begin(b, 0)
    t = a.issue(VerifiedIdentity(tenant, "Okur", True))
    assert t and g.commit(b, p.generation, _digest(t)) is not None
    out[tenant] = b
print(json.dumps(out))
