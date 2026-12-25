"""One-shot metadata operator startup: never a GA4 collector authorization.

The distinct service login and independently enrolled reviewer provide only a
current redacted metadata match. The product's normal core connector requires
an actual authenticated human Context with MFA and separate credential/write
seams. This executable does not construct such a Context, use Google, read any
provider key, write any observation, or grant collection. A positive metadata
match still exits HOLD. Default disabled; no I/O on import.
"""
import json
import os
import re
import stat
from contextlib import closing

_ROOT = "/run/secrets"
_ROLE = "ga4_core_preflight_reader"
_HOST = "smarton-customer-db.railway.internal"
_FILES = {
    "config": "ga4-core-preflight.json",
    "dsn": "ga4-core-preflight-dsn",
    "ca": "ga4-core-db-ca.pem",
    "cert": "ga4-core-preflight.crt",
    "key": "ga4-core-preflight.key",
}
_STATUS = "snapshot_v1.ga4_core_preflight_status(bytea,bigint)"
# Exact source-body pins, generated once from the reviewed SQL proposal. No
# dynamic reading of repository content or acceptance of arbitrary routines.
_PINS = {'snapshot_v1.ga4_core_peer_sha256()': ('6cdc5fabc6309a166b199b2df054294c80e214dd54081c8667ce9e8865b42fb1', False, 's'), 'snapshot_v1.ga4_core_preflight_acl()': ('4f05fd040658788e6f19347cff4bc17f654f3e5d331ed5cc4b27420f5df0f5ba', False, 's'), 'snapshot_v1.ga4_core_preflight_bound(bytea)': ('40a2c160a6e80ff65ebf04852d85a702ce02b9854814e125b26607a5bae6b5fd', False, 'v'), 'snapshot_v1.ga4_core_preflight_current(snapshot_v1.ga4_core_preflight_scope)': ('63ac7be6d67103987c30f701f2faa021e6d394a007fb7ba0037b090a182d95f8', False, 'v'), 'snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz)': ('458e47b4374f9edfe59ec35c468327e2b16bf099e7cf7972687dcc75d7c43f16', True, 'v'), 'snapshot_v1.ga4_core_revoke_review(bytea,bigint)': ('73f6c5f28865d4f9187e985a0346568f98671295cd9fa529465bf1f4e2d86109', True, 'v'), 'snapshot_v1.ga4_core_preflight_status(bytea,bigint)': ('556a15f40c0d5bf31aa760269dfd0bbfe0adf5c398db8de8da50cc783365ddb5', True, 'v')}


class PreflightUnavailable(RuntimeError):
    pass


def _deny():
    raise PreflightUnavailable("GA4 core preflight unavailable")


def _mount_file(name, limit, *, return_data):
    directory = os.open(_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        owner = os.geteuid()
        mount = os.fstat(directory)
        if mount.st_uid not in (0, owner) or mount.st_mode & 0o022:
            _deny()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        try:
            st = os.fstat(fd)
            mode = stat.S_IMODE(st.st_mode)
            permitted = ((st.st_uid == 0 and mode in (0o400, 0o440)) or
                         (st.st_uid == owner and mode in (0o400, 0o600)))
            if not stat.S_ISREG(st.st_mode) or not permitted or st.st_nlink != 1 or not 1 <= st.st_size <= limit:
                _deny()
            if not return_data:
                return None  # Never copy the private TLS key into Python.
            chunks = []
            remaining = limit + 1
            while remaining:
                data = os.read(fd, remaining)
                if not data:
                    break
                chunks.append(data)
                remaining -= len(data)
            value = b"".join(chunks)
            after = os.fstat(fd)
            if (len(value) != st.st_size or not 1 <= len(value) <= limit or
                (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_nlink, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                _deny()
            return value.decode("utf-8")
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _json(raw):
    def unique(items):
        out = dict(items)
        if len(out) != len(items):
            _deny()
        return out
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: _deny())


def _load_config():
    cfg = _json(_mount_file(_FILES["config"], 2048, return_data=True))
    if (type(cfg) is not dict or set(cfg) != {"scopeSha256", "peerSha256", "reviewGeneration"}
        or any(type(cfg[k]) is not str or not re.fullmatch(r"[a-f0-9]{64}", cfg[k]) for k in ("scopeSha256", "peerSha256"))
        or type(cfg["reviewGeneration"]) is not int or not 1 <= cfg["reviewGeneration"] <= 2**53-1):
        _deny()
    return bytes.fromhex(cfg["scopeSha256"]), bytes.fromhex(cfg["peerSha256"]), cfg["reviewGeneration"]


def _dsn(database, parse):
    d = parse(_mount_file(_FILES["dsn"], 4096, return_data=True))
    mandatory = {"host", "port", "dbname", "user", "password", "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout"}
    if type(d) is not dict or set(d) != mandatory:
        _deny()
    if (d["host"] != _HOST or d["port"] != "5432" or d["dbname"] != database or d["user"] != _ROLE
        or d["sslmode"] != "verify-full" or d["connect_timeout"] not in ("2", "3", "4", "5")
        or type(d["password"]) is not str or not 1 <= len(d["password"]) <= 1024 or "\0" in d["password"]
        or any(d[k] != _ROOT + "/" + _FILES[f] for k, f in (("sslrootcert", "ca"), ("sslcert", "cert"), ("sslkey", "key")))):
        _deny()
    for k in ("ca", "cert", "key"):
        _mount_file(_FILES[k], 65536, return_data=False)
    return d


def _current_role(db, database, peer):
    got = db.execute("""SELECT current_database(),current_user,session_user,
      current_setting('transaction_isolation'),current_setting('transaction_read_only'),
      pg_my_temp_schema()=0,NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole
      AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
      (SELECT sha256(convert_to(jsonb_build_array(client_dn,client_serial::text,issuer_dn)::text,'UTF8'))
       FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl AND version IN ('TLSv1.2','TLSv1.3')
       AND client_dn IS NOT NULL AND issuer_dn IS NOT NULL AND client_serial>0)
      FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
    if got != (database, _ROLE, _ROLE, "read committed", "off", True, True, True, peer):
        _deny()
    if db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE')
      AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
      AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
       AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
       AND has_function_privilege(current_user,p.oid,'EXECUTE')
       AND p.oid<>to_regprocedure(%s))
      AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
       AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
       AND c.relkind IN ('r','p','v','m','f')
       AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
            OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""", (_STATUS,)).fetchone() != (True,):
        _deny()
    for signature, (digest, definer, volatile) in _PINS.items():
        row = db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),r.rolname,
          p.prosecdef,p.provolatile::text,cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
          NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
          FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure(%s)""", (signature,)).fetchone()
        if row != (digest, "snapshot_owner", definer, volatile, True, True):
            _deny()


def inspect():
    """Actual independent metadata startup. Never opens Google/Vault secrets."""
    enabled = os.environ.get("SMARTON_GA4_CORE_PREFLIGHT_ENABLE", "0")
    if enabled not in ("0", "1") or any(os.environ.get(k, "0") != "0" for k in (
            "SMARTON_GA4_CORE_COLLECT_ENABLE", "SMARTON_GA4_ENABLE", "SMARTON_GA4_EXTENDED_COLLECT_ENABLE")):
        _deny()
    if enabled == "0":
        return "DISABLED"
    if os.geteuid() == 0 or any(k.startswith("PG") or k.startswith("SMARTON_DB_") for k in os.environ):
        _deny()
    database = os.environ.get("SMARTON_DATABASE", "")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,63}", database):
        _deny()
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    scope, peer, generation = _load_config()
    dsn = _dsn(database, conninfo_to_dict)
    with closing(psycopg.connect(**dsn, autocommit=False, application_name="smarton-ga4-core-preflight")) as db:
        if db.autocommit is not False or db.info.transaction_status.name != "IDLE":
            _deny()
        with db.transaction():
            # Canonical current-source locks require a transaction that permits
            # row locks, but this login has no table writes or append API.
            db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL lock_timeout='3s'")
            db.execute("SET LOCAL statement_timeout='5s'")
            _current_role(db, database, peer)
            row = db.execute("SELECT snapshot_v1.ga4_core_preflight_status(%s,%s)", (scope, generation)).fetchone()
            if row not in (("HOLD",), ("METADATA_MATCHED_EXECUTION_HOLD",)):
                _deny()
            return row[0]


def main():
    try:
        result = inspect()
    except Exception:
        result = "HOLD"
    print(result)
    # No provider/collector activation, even with matching reviewed metadata.
    return 0 if result == "DISABLED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
