"""D04 079fc9a on real PostgreSQL. Fictional data only. Observations, no pass/fail claim."""
import json, sys, psycopg
sys.path.insert(0, "ops-probe")
from profile_store import ProfileAPI
A = dict(host="127.0.0.1", port=55432, dbname="postgres", password="x")
up = open("ops-probe/draft.sql").read().split("-- Down")[0]
def out(name, value): print("PROBE", name, value)
def sql(user, q, args=(), tenant=None):
    try:
        with psycopg.connect(**A, user=user) as c:
            if tenant: c.execute("SELECT set_config('smarton.tenant',%s,true)", (tenant,))
            r = c.execute(q, args); return r.fetchall() if r.description else "ok"
    except psycopg.Error as e: return f"{type(e).__name__}: {str(e).splitlines()[0]}"
def apply(text):
    try:
        with psycopg.connect(**A, user="postgres", autocommit=True) as c: c.execute(text)
        return "ok"
    except psycopg.Error as e: return f"{type(e).__name__}: {str(e).splitlines()[0]}"
apply("CREATE ROLE profile_reader LOGIN PASSWORD 'x' NOSUPERUSER NOBYPASSRLS; CREATE ROLE profile_seed LOGIN PASSWORD 'x' NOSUPERUSER NOBYPASSRLS")
out("1_exact_draft_applies", apply(up))
exists = sql("postgres", "SELECT to_regnamespace('profile_v1') IS NOT NULL")[0][0]
out("1_schema_exists_after_exact_draft", exists)
imp = "SELECT profile_v1.import_profile(%s,'brand',%s,%s::jsonb,9999999999)"
rd = "SELECT payload FROM profile_v1.read_profile(%s,'brand',1)"
def behaviour(tag):
    apply("INSERT INTO profile_v1.tenant VALUES ('cam'),('lale')")
    out(tag + "_import", sql("profile_seed", imp, ("cam", "k1", json.dumps({"name": "Cam"}))))
    out(tag + "_reader_any_tenant_by_argument", sql("profile_reader", rd, ("cam",)))
    out(tag + "_reader_bound_to_lale_reads_cam", sql("profile_reader", rd, ("cam",), "lale"))
    out(tag + "_reader_direct_select", sql("profile_reader", "SELECT * FROM profile_v1.profile"))
    out(tag + "_nested_reserved", sql("profile_seed", imp, ("cam", "k2", '{"name":{"password":"fictional"}}')))
    out(tag + "_seed_other_tenant_by_argument", sql("profile_seed", imp, ("lale", "k1", '{"name":"x"}')))
    out(tag + "_free_text_value", sql("profile_seed", imp, ("cam", "k4", '{"name":"child Ada, born 2019"}')))
if exists: behaviour("2_exact")
else:
    # Ops test-only repair of the first blocker, to show what remains behind it. Not D04's code.
    fixed = up.replace("FOREACH v_key IN SELECT", "FOR v_key IN SELECT").replace("FOREACH v_value IN SELECT", "FOR v_value IN SELECT")
    out("2_loop_syntax_repaired_applies", apply(fixed)); behaviour("2_repaired")
    if "ok" == apply("CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public"):
        body = sql("postgres", "SELECT pg_get_functiondef('profile_v1.import_profile'::regproc)")
        if isinstance(body, list):
            out("3_digest_repaired_applies", apply(body[0][0].replace("encode(digest(p_payload::text, 'sha256'), 'hex')", "encode(sha256(convert_to(p_payload::text,'UTF8')),'hex')")))
            behaviour("3_repaired")
api = ProfileAPI()
for n, p in (("nested", {"name": {"password": "x"}}), ("case", {"Password": "x"}), ("list", {"name": [{"child_name": "x"}]})):
    out("4_python_reserved_" + n, api.import_profile("cam", "s", "brand", "k-" + n, p, 9999999999).status)
b = {"name": {"name": "a"}}; api.import_profile("cam", "s", "brand", "m", b, 9999999999); b["name"]["name"] = "b"
r = api.read_profile("cam", "s", "brand", 1).body; r["payload"]["name"]["name"] = "c"
out("4_python_stored_version_changed_by_caller", api.read_profile("cam", "s", "brand", 1).body["payload"] != {"name": {"name": "a"}})
out("4_python_uses_postgres", "psycopg" in open("ops-probe/profile_store.py").read())
