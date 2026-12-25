#!/usr/bin/env python3
"""Review-only operator for a NEW enrollment-capable customer PG16 cluster, local peer only.

Not invoked by the customer app, does not activate a phase, does not provision
a cloud service or run proposals. Keep customer credentials out of source/logs.
The caller must independently approve the isolated volume, reviewed role
manifest and canonical migration. See customer-local-bootstrap-review.md.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from deploy.smarton.roles import CANONICAL
from internal.db.migration_authority import migrate
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from deploy.smarton.onboard_customer import request_digests,operation

SOCKET_DIR="/var/run/postgresql"
DATABASE="smarton"
POSTGRES_UID=70  # reviewed Alpine PG16 image; no host/user fallback
MARKER_SCHEMA="smarton_customer_boundary"
MARKER_SCOPE="SMARTON_CUSTOMER_FRESH_ENROLLMENT_OPERATOR_V1"
ACTORS={"approve":("tenant_onboarding_issuer",1171),"apply":("tenant_onboarding_runtime",1172),
        "revoke":("tenant_onboarding_revoker",1173),"audit":("tenant_onboarding_auditor",1174)}
ENROLLMENT_ROLES=frozenset(role for role,uid in ACTORS.values())
DORMANT=frozenset(CANONICAL)-CUSTOMER_ROLES-ENROLLMENT_ROLES-{"owner_password_runtime"}
ROLE_NAMES=tuple(sorted(DORMANT|CUSTOMER_ROLES|ENROLLMENT_ROLES|{"snapshot_owner"}))
ACTOR_DIR=Path("/run/customer-enrollment")
ACTOR_FILES={"policy.json","approval.json","cluster-commitment.json"}
HEX64=re.compile(r"[0-9a-f]{64}",re.ASCII)

class Rejected(RuntimeError):
    """A constant bounded reason; do not print driver/SQL/secret diagnostics."""


def need(value,reason):
    if not value:
        raise Rejected(reason)


def unique(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,"duplicate-input")
        result[key]=value
    return result


def input_for(phase,raw):
    need(0<len(raw)<=16384,"input-length")
    try:
        obj=json.loads(raw,object_pairs_hook=unique,
                       parse_constant=lambda _:(_ for _ in ()).throw(Rejected("nonfinite-input")))
    except (ValueError,UnicodeError,TypeError):
        raise Rejected("input-json") from None
    required={"version","clusterNonce","passwords"} if phase=="bootstrap" else {"version","clusterNonce"}
    need(type(obj) is dict and set(obj)==required and type(obj["version"]) is int and obj["version"]==1,"input-fields")
    nonce=obj["clusterNonce"]
    need(type(nonce) is str and HEX64.fullmatch(nonce) is not None,"nonce-shape")
    digest=hashlib.sha256(bytes.fromhex(nonce)).hexdigest()
    if phase=="migrate":
        return digest,None
    passwords=obj["passwords"]
    need(type(passwords) is dict and set(passwords)==CUSTOMER_ROLES,"role-inventory")
    need(all(type(v) is str and HEX64.fullmatch(v) for v in passwords.values()),"password-shape")
    need(len(set(passwords.values()))==len(CUSTOMER_ROLES) and nonce not in passwords.values(),"independent-credentials")
    return digest,passwords


def local_identity(conn,user):
    # Peer authentication is independently supplied by the dedicated product
    # image. This check rejects a remote or wrong cluster even after connecting.
    row=conn.execute("""
        SELECT current_database(),current_user,session_user,
          inet_client_addr() IS NULL,inet_server_addr() IS NULL,
          current_setting('listen_addresses'),current_setting('server_version_num')::integer,
          current_setting('password_encryption'),current_setting('log_statement'),
          current_setting('log_min_error_statement'),r.rolsuper,
          r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolinherit,r.rolreplication
        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user
    """).fetchone()
    need(row is not None and row[:6]==(DATABASE,user,user,True,True,"")
         and 160000<=row[6]<170000 and row[7:10]==("scram-sha-256","none","panic"),
         "local-peer-pg16")
    if user=="smarton_admin":
        need(row[10] is True,"bootstrap-admin")
        path=conn.execute("SELECT current_setting('data_directory'),current_setting('hba_file'),current_setting('ident_file')").fetchone()
        need(path==("/var/lib/postgresql/data/pgdata",
                   "/run/smarton-customer-enrollment-mtls/pg_hba.conf",
                   "/run/smarton-customer-enrollment-mtls/pg_ident.conf"),"customer-product-paths")
        # Exact local bootstrap map, nothing may listen on TCP (also checked
        # above). The catalog report excludes comments and blank lines.
        hba=conn.execute("""SELECT type,database,user_name,address,auth_method,options,error
          FROM pg_catalog.pg_hba_file_rules ORDER BY line_number""").fetchall()
        need(len(hba)==6 and hba[0]==("local",["all"],["smarton_admin"],None,"peer",["map=customer_bootstrap"],None)
             and all(r[4]=="reject" and r[6] is None for r in hba[1:]),"bootstrap-hba")
    else:
        need(user in ENROLLMENT_ROLES|{"snapshot_owner"} and row[10:]==(False,False,False,False,False,False),"local-scoped-actor")


def provision(conn,digest,passwords):
    from psycopg import sql
    with conn.transaction():
        local_identity(conn,"smarton_admin")
        conn.execute("SET LOCAL lock_timeout='5s'")
        conn.execute("SET LOCAL statement_timeout='30s'")
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(7162857602340991)")
        owner=conn.execute("SELECT pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname=current_database()").fetchone()
        need(owner==("smarton_admin",),"fresh-database-owner")
        # Fresh cluster only. Never reset/adopt an owner cluster or rerun roles
        # on an ambiguous partially provisioned cluster.
        need(conn.execute("SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname NOT IN ('public','pg_catalog','pg_toast','information_schema')").fetchone()==(0,),"fresh-schema")
        need(conn.execute("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").fetchone()==(0,),"fresh-public")
        need(conn.execute("SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname=ANY(%s)",(list(ROLE_NAMES)+["owner_password_runtime"],)).fetchone()==(0,),"fresh-roles")
        for role in ROLE_NAMES:
            # SQL utility parameters do not accept placeholders in this DDL;
            # strict random hex and psycopg Literal/Identifier avoid interpolation.
            query=sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(
                sql.Identifier(role),sql.Literal(passwords.get(role)))
            conn.execute(query)
        conn.execute("REVOKE CONNECT ON DATABASE smarton FROM PUBLIC")
        for role in sorted(CUSTOMER_ROLES|ENROLLMENT_ROLES|{"snapshot_owner"}):
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        conn.execute("ALTER DATABASE smarton OWNER TO snapshot_owner")
        # Independent fresh-cluster commitment. No real customer identity
        # appears here and no runtime role can read it; snapshot_owner only
        # gets SELECT, never UPDATE, on an admin-owned table.
        conn.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION smarton_admin").format(sql.Identifier(MARKER_SCHEMA)))
        conn.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(sql.Identifier(MARKER_SCHEMA)))
        conn.execute("""CREATE TABLE smarton_customer_boundary.local_operator_marker (
                  scope text PRIMARY KEY, nonce_sha256 text NOT NULL CHECK(length(nonce_sha256)=64))""")
        conn.execute("REVOKE ALL ON smarton_customer_boundary.local_operator_marker FROM PUBLIC")
        conn.execute("INSERT INTO smarton_customer_boundary.local_operator_marker VALUES (%s,%s)",(MARKER_SCOPE,digest))
        for role in sorted(ENROLLMENT_ROLES|{"snapshot_owner"}):
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA smarton_customer_boundary TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT SELECT ON smarton_customer_boundary.local_operator_marker TO {}").format(sql.Identifier(role)))
        rows=conn.execute("""SELECT rolname,rolpassword IS NOT NULL,has_database_privilege(rolname,current_database(),'CONNECT')
                      FROM pg_catalog.pg_authid WHERE rolname=ANY(%s) ORDER BY rolname""",(list(ROLE_NAMES),)).fetchall()
        need(rows==[(r,r in CUSTOMER_ROLES,r in CUSTOMER_ROLES or r in ENROLLMENT_ROLES or r=="snapshot_owner") for r in ROLE_NAMES],"provision-role-boundary")
    return {"scope":"customer-local-enrollment-bootstrap","roleCount":len(ROLE_NAMES),"runtimeRoleCount":len(CUSTOMER_ROLES),
            "peerEnrollmentRoleCount":len(ENROLLMENT_ROLES),"dormantWithNoPasswordOrConnect":len(DORMANT),"ownerClusterReuse":False}


def migrate_local(conn,digest):
    with conn.transaction():
        local_identity(conn,"snapshot_owner")
        row=conn.execute("""SELECT scope,nonce_sha256,
            pg_get_userbyid(c.relowner),has_table_privilege(current_user,c.oid,'UPDATE')
            FROM smarton_customer_boundary.local_operator_marker m
            CROSS JOIN pg_catalog.pg_class c WHERE c.oid='smarton_customer_boundary.local_operator_marker'::regclass""").fetchall()
        need(row==[(MARKER_SCOPE,digest,"smarton_admin",False)],"fresh-cluster-commitment")
    # Canonical authority has its own atomic pinned ledger transaction.
    result=migrate(conn,expected_database=DATABASE)
    return {"scope":"customer-local-canonical-migration","current":result["current"],"applied":result["applied"],
            "proposalMigrations":0,"customerData":False}


def actor_files(uid):
    # Four independently provisioned root-owned read-only input mounts, never
    # a customer UI path or a role-selected DSN. No raw values emitted.
    dfd=os.open(ACTOR_DIR,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(dfd)
        need((st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o550)
             and set(os.listdir(dfd))==ACTOR_FILES,"actor-directory")
        data={}
        for name,limit in (("policy.json",131072),("approval.json",4096),("cluster-commitment.json",4096)):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
            with os.fdopen(fd,"rb") as f:
                info=os.fstat(f.fileno())
                need(stat.S_ISREG(info.st_mode) and (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(0,uid,0o440)
                     and info.st_nlink==1 and 0<info.st_size<=limit,"actor-file")
                raw=f.read(limit+1)
                need(len(raw)==info.st_size,"actor-file-size")
                data[name]=raw
    finally:
        os.close(dfd)
    marker=json.loads(data["cluster-commitment.json"],object_pairs_hook=unique)
    need(type(marker) is dict and set(marker)=={"version","scope","nonceSHA256"} and type(marker["version"]) is int
         and marker["version"]==1 and marker["scope"]==MARKER_SCOPE and type(marker["nonceSHA256"]) is str
         and HEX64.fullmatch(marker["nonceSHA256"]),"actor-cluster-commitment")
    policy=json.loads(data["policy.json"],object_pairs_hook=unique)
    need(type(policy) is dict and policy.get("provider_ref")=="smarton-customer"
         and "smarton-owner-idp" not in str(policy.get("issuer","")).lower(),"customer-idp-only")
    # Existing canonical exact owner-approved request and policy hashing.
    values=request_digests(data["policy.json"],data["approval.json"])
    return marker["nonceSHA256"],values


def operate_local(conn,mode,digest,values):
    role,_=ACTORS[mode]
    with conn.transaction():
        local_identity(conn,role)
        row=conn.execute("""SELECT scope,nonce_sha256,pg_get_userbyid(c.relowner),
            has_table_privilege(current_user,c.oid,'UPDATE')
            FROM smarton_customer_boundary.local_operator_marker
            CROSS JOIN pg_catalog.pg_class c
            WHERE c.oid='smarton_customer_boundary.local_operator_marker'::regclass""").fetchall()
        need(row==[(MARKER_SCOPE,digest,"smarton_admin",False)],"actor-fresh-cluster")
    if mode=="audit":
        with conn.transaction():
            a,p,b,t,s=values
            row=conn.execute("""SELECT policy_digest,binding_digest,tenant_id,subject,
               consumed_at IS NOT NULL,revoked_at IS NOT NULL,
               EXISTS(SELECT 1 FROM snapshot_v1.tenant_onboarding_audit d
                WHERE d.approval_digest=a.approval_digest AND d.policy_digest=a.policy_digest
                AND d.binding_digest=a.binding_digest AND d.tenant_id=a.tenant_id AND d.subject=a.subject)
               FROM snapshot_v1.tenant_onboarding_approval a WHERE approval_digest=%s""",(a,)).fetchone()
            need(row is not None and row[:4]==(p,b,t,s)
                 and (row[4],row[5],row[6]) in ((True,False,True),(False,True,False),(False,False,False)),
                 "actor-audit-scope")
            return {"scope":"local-peer-enrollment","action":"audit","consumed":row[4],"revoked":row[5],"auditCommitted":row[6]}
    # Same reviewed one-shot DB authority; no new mutation or alternate policy.
    operation(conn,mode,values)
    return {"scope":"local-peer-enrollment","action":mode,"committed":True}


def main():
    import psycopg
    need(len(sys.argv)==2 and sys.argv[1] in ("bootstrap","migrate",*ACTORS),"phase")
    phase=sys.argv[1]
    need(os.environ.get("SMARTON_CUSTOMER_DB_ENROLLMENT_OPERATOR_APPROVED")=="1"
         and os.environ.get("SMARTON_CUSTOMER_DB_ENROLLMENT_ACTION")==phase,"operator-approval")
    uid=ACTORS[phase][1] if phase in ACTORS else POSTGRES_UID
    need(os.getuid()==os.geteuid()==uid and os.getgid()==os.getegid()==uid,"operator-os-peer")
    need(not any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_")) for k in os.environ),"forbidden-environment")
    sock=Path(SOCKET_DIR)/".s.PGSQL.5432"
    st=sock.lstat()
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid==POSTGRES_UID,"private-local-socket")
    if phase in ACTORS:
        digest,values=actor_files(uid)
        user=ACTORS[phase][0]
        with psycopg.connect(host=SOCKET_DIR,port=5432,dbname=DATABASE,user=user,
                             connect_timeout=5,sslmode="disable",autocommit=False,
                             application_name="smarton-customer-peer-enrollment") as conn:
            result=operate_local(conn,phase,digest,values)
    else:
        need(not os.path.lexists(ACTOR_DIR),"no-actor-mount-for-admin")
        digest,passwords=input_for(phase,sys.stdin.buffer.read(16385))
        user="smarton_admin" if phase=="bootstrap" else "snapshot_owner"
        with psycopg.connect(host=SOCKET_DIR,port=5432,dbname=DATABASE,user=user,
                             connect_timeout=5,sslmode="disable",autocommit=False,
                             application_name="smarton-customer-local-operator") as conn:
            result=provision(conn,digest,passwords) if phase=="bootstrap" else migrate_local(conn,digest)
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    try:
        main()
    except BaseException:
        # No raw exceptions, SQL, passwords, nonce, or environment in output.
        print("customer local operator rejected",file=sys.stderr)
        raise SystemExit(1)
