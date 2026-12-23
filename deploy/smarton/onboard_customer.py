"""Trusted owner-operator onboarding; no browser/API route, no credentials printed."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys

ROLE = {"approve":"tenant_onboarding_issuer","apply":"tenant_onboarding_runtime",
        "revoke":"tenant_onboarding_revoker"}
ROOT = Path("/run/onboarding")
CA = "/run/secrets/smarton-db-ca.pem"

def protected_read(path, limit):
    # Open without following replacement symlinks and verify actual opened inode.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode) not in (0o400,0o440):
            raise ValueError("operator reference permissions")
        data=f.read(limit+1)
        if not data or len(data)>limit:
            raise ValueError("operator reference")
        return data

def unique(pairs):
    out=dict(pairs)
    if len(out)!=len(pairs):raise ValueError("duplicate")
    return out

def read_json(raw):
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique)

def label(value):
    return type(value) is str and 1<=len(value)<=256 and value.strip() and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in value)

def request_digests(raw_policy,raw_request):
    # Exactly approved external subject in exact immutable IdP policy.
    from urllib.parse import urlsplit
    policy=read_json(raw_policy); req=read_json(raw_request)
    if type(req) is not dict or set(req)!={"approval_nonce","external_subject","tenant","subject","provider_ref","owner_evidence_sha256"}:
        raise ValueError("request")
    if any(not label(req[x]) for x in ("external_subject","tenant","subject","provider_ref")):
        raise ValueError("identity")
    if not re.fullmatch(r"[0-9a-f]{64}",req["approval_nonce"]) or not re.fullmatch(r"[0-9a-f]{64}",req["owner_evidence_sha256"]):
        raise ValueError("approval evidence")
    if type(policy) is not dict or set(policy)!={"issuer","authorization_endpoint","token_endpoint","jwks_endpoint","client_id","provider_ref","keys","bindings","mfa_acr"}:
        raise ValueError("provider policy")
    issuer=urlsplit(policy["issuer"])
    if issuer.scheme!="https" or not issuer.hostname or issuer.username or issuer.password or issuer.query or issuer.fragment:
        raise ValueError("provider issuer")
    if req["provider_ref"]!=policy["provider_ref"] or type(policy["bindings"]) is not dict:
        raise ValueError("provider reference")
    if policy["bindings"].get(req["external_subject"])!={"tenant":req["tenant"],"subject":req["subject"]}:
        raise ValueError("binding not approved")
    if sum(value=={"tenant":req["tenant"],"subject":req["subject"]} for value in policy["bindings"].values())!=1:
        raise ValueError("ambiguous local binding")
    policy_sha=sha256(raw_policy).digest()
    binding_sha=sha256(json.dumps([policy["issuer"],policy["client_id"],req["provider_ref"],req["external_subject"],
      req["tenant"],req["subject"]],separators=(",",":"),ensure_ascii=True).encode("ascii")).digest()
    approval_sha=sha256(b"SMARTon-onboarding-018\x00"+bytes.fromhex(req["approval_nonce"])+
                        bytes.fromhex(req["owner_evidence_sha256"])+policy_sha+binding_sha).digest()
    return approval_sha,policy_sha,binding_sha,req["tenant"],req["subject"]

def connect_config(raw,role):
    from psycopg.conninfo import conninfo_to_dict
    c=conninfo_to_dict(raw.decode("utf-8").strip())
    if set(c)-{"host","port","dbname","user","password","sslmode","sslrootcert","connect_timeout"}:
        raise ValueError("connection options")
    if c.get("user")!=role or c.get("dbname")!="smarton" or c.get("sslmode")!="verify-full" or c.get("sslrootcert")!=CA or not c.get("password") or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",c.get("host","")) or any(k.startswith("PG") for k in os.environ):
        raise ValueError("connection")
    return c

def operation(conn,mode,values):
    expected=ROLE[mode]
    # No inherited connection identity, membership, elevated role or GUC.
    if conn.autocommit is not False or conn.info.transaction_status.name!="IDLE":
        raise ValueError("operator connection")
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
        conn.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        got=conn.execute("""SELECT current_database(),current_user,session_user,
          r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole
          AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication,
          NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid),
          nullif(current_setting('smarton.tenant',true),'') IS NULL,
          nullif(current_setting('smarton.session_digest',true),'') IS NULL,pg_my_temp_schema()=0
          FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
        if got!=("smarton",expected,expected,True,True,True,True,True):
            raise ValueError("operator role")
        conn.execute("SET LOCAL statement_timeout='10s'")
        conn.execute("SET LOCAL lock_timeout='5s'")
        if mode=="approve":
            conn.execute("""INSERT INTO snapshot_v1.tenant_onboarding_approval
              (approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at)
              VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '9 minutes')""",values)
        elif mode=="apply":
            row=conn.execute("SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,%s,%s)",values).fetchone()
            if row!=(True,):raise ValueError("approval denied")
        elif mode=="revoke":
            changed=conn.execute("""UPDATE snapshot_v1.tenant_onboarding_approval
              SET revoked_at=clock_timestamp() WHERE approval_digest=%s AND consumed_at IS NULL AND revoked_at IS NULL""",(values[0],))
            if changed.rowcount!=1:raise ValueError("revocation denied")
        else:raise ValueError("unsupported")

if __name__=="__main__":
    try:
        if len(sys.argv)!=2 or sys.argv[1] not in ROLE:raise ValueError("mode")
        mode=sys.argv[1]
        values=request_digests(protected_read(ROOT/"smarton-oidc-policy.json",131072),
                               protected_read(ROOT/"owner-approved-binding.json",4096))
        import psycopg
        config=connect_config(protected_read(ROOT/"smarton-onboarding-dsn",4096),ROLE[mode])
        with psycopg.connect(**config,autocommit=False) as conn:
            operation(conn,mode,values)
        print("Operator action committed; no identity or credential printed")
    except Exception:
        raise SystemExit("Onboarding action rejected; no result assumed") from None
