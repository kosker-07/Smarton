import sys, psycopg
sys.path.insert(0, "ops-probe")
from profile_store import ProfileAPI
A = dict(host="127.0.0.1", port=55432, dbname="postgres", password="x")
up = open("ops-probe/draft.sql").read().split("-- Down")[0]
def out(name, value): print("PROBE", name, value)
def sql(user, q, tenant=None, args=()):
    try:
        with psycopg.connect(**A, user=user) as c:
            if tenant is not None: c.execute("SELECT set_config('smarton.tenant',%s,true)", (tenant,))
            r = c.execute(q, args); return r.fetchall() if r.description else "ok"
    except psycopg.Error as e: return type(e).__name__
with psycopg.connect(**A, user="postgres", autocommit=True) as c:
    for r in ("profile_reader", "profile_seed"): c.execute(f"CREATE ROLE {r} LOGIN PASSWORD 'x' NOSUPERUSER NOBYPASSRLS")
    c.execute(up)
    c.execute("INSERT INTO profile_v1.tenant VALUES ('cam'),('lale')")
ins = "INSERT INTO profile_v1.profile VALUES (%s,'brand',%s,%s,%s::jsonb,9999999999,1)"
out("seed_insert_own", sql("profile_seed", ins, "cam", ("cam", 1, "k1", "{}")))
out("seed_insert_other", sql("profile_seed", ins, "lale", ("lale", 1, "k1", "{}")))
out("seed_write_into_foreign_tenant", sql("profile_seed", ins, "cam", ("lale", 2, "k2", "{}")))
q = "SELECT tenant_id FROM profile_v1.profile ORDER BY 1"
out("reader_no_tenant", sql("profile_reader", q))
out("reader_cam", sql("profile_reader", q, "cam"))
out("reader_same_login_switches_to_lale", sql("profile_reader", q, "lale"))
for n, s in (("update", "UPDATE profile_v1.profile SET payload='{}'"), ("delete", "DELETE FROM profile_v1.profile"), ("insert", "INSERT INTO profile_v1.tenant VALUES ('x')"), ("tenant_list", "SELECT * FROM profile_v1.tenant")):
    out("reader_" + n, sql("profile_reader", s, "cam"))
out("seed_update", sql("profile_seed", "UPDATE profile_v1.profile SET active=false", "cam"))
out("seed_version_gap", sql("profile_seed", ins, "cam", ("cam", 99, "k99", "{}")))
out("db_accepts_reserved_key", sql("profile_seed", ins, "cam", ("cam", 100, "k100", '{"password":"fictional"}')))
api = ProfileAPI()
for n, p in (("top", {"password": "x"}), ("nested", {"a": {"password": "x"}}), ("case", {"Password": "x"}), ("list", {"a": [{"child_name": "x"}]})):
    out("python_reserved_" + n, api.import_profile("cam", "s", "brand", "k-" + n, p, 9999999999).status)
b = {"a": {"b": 1}}; api2 = ProfileAPI(); api2.import_profile("cam", "s", "brand", "m", b, 9999999999); b["a"]["b"] = 2
out("python_stored_version_changed_by_caller", api2.read_profile("cam", "s", "brand", 1).body["payload"] != {"a": {"b": 1}})
out("python_expiry_not_integer", api2.import_profile("cam", "s", "brand", "z", {}, "x").status)
out("python_uses_postgres", "psycopg" in open("ops-probe/profile_store.py").read())
