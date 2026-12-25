#!/usr/bin/env python3
"""Fresh prospective strategy+GA4 local-peer schema installer, review only.

No runtime network activation, provider/credential enrollment, production
deployment, volume adoption or arbitrary SQL. Exact canonical functions retain
their own atomic transactions; append-only intent/completion journal records
reviewed phase order. Exact proposal SQL and journal commit atomically.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha1,sha256
import json,os,re,stat,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from deploy.smarton.roles import CANONICAL
from deploy.smarton.customer_strategy_schema_plan import A13_DEFERRED,PRE_CANONICAL_CUSTOMER_ROLES,STRATEGY_ROLES,ZERO_PARAMETER_LOGGING,STAGES
from deploy.smarton.customer_strategy_ga4_host_review import read_regular
from deploy.smarton.customer_db_business_operator import scram_matches
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from internal.db.migration_authority import migrate,_PLAN
from internal.db.profile_migration import migrate_profile,_PIN as PROFILE_PIN
from internal.db.ga4_customer_migration import migrate_ga4_customer,PIN as GA4_PIN
from internal.db.a13_migration import migrate_a13,PLAN as A13_PLAN
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source,PIN as A13_SOURCE_PIN

PINS={
    "deploy/smarton/roles.py": "c46e1393682fd0ca047f5a1bcbc195c6cffb3437",
    "deploy/smarton/customer_strategy_schema_plan.py": "51377e58c7cf4c6d06ec035edc022f9ad5728217",
    "deploy/smarton/customer_strategy_ga4_host_review.py": "4560f8884118afcd49254677be93379f6427d2b5",
    "deploy/smarton/customer_strategy_ga4_dormant_catalog_review.sql": "62aca6c42cb285e5bd4caec4b0e4a3b8eacaa83e",
    "internal/db/migration_authority.py": "4a9a873ae4993432030a5801fb641d71551f39b8",
    "internal/db/profile_migration.py": "5fca670d909e0b92e22143582e624b49419718a7",
    "internal/db/ga4_customer_migration.py": "ba1a76c02a072b82ff51080a37f3ca13a73f0c06",
    "internal/db/a13_migration.py": "e460336ef8cdb4cbf3e3b0e693a2ac1c2f4a953a",
    "internal/db/a13_source_migration.py": "dd038cefbc1d95a063020fce3ad9a4be625bf244",
    "internal/runtime/railway_customer_db_params.py": "723e7117d069556be83e9c6bc099ac763894cc61",
    "deploy/smarton/customer_db_business_operator.py": "c337a70d641b4cada32f87283ca3e0a4feaa8f62"
}
DB="smarton";ADMIN="smarton_admin";OWNER="snapshot_owner";UID=70
SCHEMA="smarton_prospective_boundary";SCOPE="SMARTON_FRESH_STRATEGY_GA4_SCHEMA_REVIEW_V1"
SOCKET="/var/run/postgresql";LOCK=7162857602340887
HEX=re.compile(r"[0-9a-f]{64}",re.ASCII)
PROFILE_TEMP=frozenset(("profile_writer","profile_approver"))
A13_TEMP=A13_DEFERRED-CUSTOMER_ROLES
TEMP=PROFILE_TEMP|A13_TEMP
CREDENTIAL_ROLES=CUSTOMER_ROLES|TEMP
INITIAL=(frozenset(CANONICAL)-{"owner_password_runtime"})|PRE_CANONICAL_CUSTOMER_ROLES|{OWNER}
EXTRA=STRATEGY_ROLES|{"customer_offboard_approver","customer_offboard_runtime","customer_offboard_auditor","deepseek_vault_writer"}
GA4=frozenset(("ga4_core_preflight_reader","ga4_core_consent_reviewer","ga4_core_consent_operator","ga4_core_execution_source","ga4_core_execution_audit","ga4_observation_writer"))
FINAL=INITIAL|CREDENTIAL_ROLES|EXTRA|GA4|{"profile_owner"}
PROPOSALS=(
 ("vault_enrollment_binding.proposal.sql","ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7",OWNER),
 *STAGES,
 ("customer_offboard_v1.proposal.sql","cdcf4a67afb3e847a356f7f10e01a6df46cb90d61df3e38d5a9341481712b7f9",OWNER),
 ("provider_vault_writer_split_v1.proposal.sql","6a378237b3a82e9115f40243caf7bcf8adb8792ec0e6a09345012a1c156908e3",OWNER),
)
GA4_PROPOSALS=(
 ("ga4_core_collector_preflight_v1.proposal.sql","82eb785a7d639154f416b6d1f54c3313889ba022042db1e789d8986d78a030e5",ADMIN),
 ("ga4_core_consent_operator_v1.proposal.sql","e1397ed7abf181b666ec6c1177d7c5cf7aa552e2a54ec2a5583389133a03a49e",ADMIN),
 ("ga4_core_execution_v1.proposal.sql","3598f5d2da7943981e8e65253ae7e1392f06c86ae27d4dafd87c61129b19bb4e",ADMIN),
)
CANONICAL_PINS=tuple((v,h) for v,_,h in _PLAN)+(("019_profile",PROFILE_PIN),("020_ga4_customer",GA4_PIN))+tuple((v,h) for v,_,h in A13_PLAN)+(("024_a13_ga4_source_lineage",A13_SOURCE_PIN),)
class Rejected(RuntimeError):pass
def need(value,reason):
    if not value:raise Rejected(reason)
def encoded(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False,default=str).encode()
def digest(v):return sha256(encoded(v)).hexdigest()
def blob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def unique(items):
    out={}
    for k,v in items:
        need(k not in out,"duplicate input");out[k]=v
    return out
def parse(raw):
    need(0<len(raw)<=16384,"input bound")
    v=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(Rejected("constant")))
    need(type(v) is dict and set(v)=={"version","clusterNonce","passwords"} and type(v["version"]) is int and v["version"]==1,"input shape")
    nonce=v["clusterNonce"];pw=v["passwords"]
    need(type(nonce) is str and HEX.fullmatch(nonce) and type(pw) is dict and set(pw)==CREDENTIAL_ROLES,"role credentials")
    need(all(type(p) is str and HEX.fullmatch(p) for p in pw.values()) and len(set(pw.values()))==len(pw) and nonce not in pw.values(),"independent credentials")
    return sha256(bytes.fromhex(nonce)).hexdigest(),pw

@dataclass(frozen=True)
class Step:
    name:str;actor:str;kind:str;pin:str;canonical_count:int;path:str=""
def plan():
    def local_step(name,actor,count):
        return Step(name,actor,"atomic",digest([SCOPE,name,actor]),count)
    entries=[
      local_step("bootstrap",ADMIN,0),
      Step("canonical-018",OWNER,"canonical",digest(_PLAN),17),
      Step("canonical-019",ADMIN,"canonical",PROFILE_PIN,18),
      local_step("retire-profile-temporary-roles",ADMIN,18),
      Step("canonical-020",ADMIN,"canonical",GA4_PIN,19),
      Step("canonical-021-023",ADMIN,"canonical",digest(A13_PLAN),22),
      Step("canonical-024",ADMIN,"canonical",A13_SOURCE_PIN,23),
      Step("verify-024-owner",OWNER,"canonical",A13_SOURCE_PIN,23),
      local_step("retire-a13-and-provision-strategy-roles",ADMIN,23),
    ]
    entries += [Step("proposal-"+n.removesuffix(".proposal.sql").removesuffix(".integration.sql"),a,"proposal",h,23,"internal/db/"+n) for n,h,a in PROPOSALS]
    entries.append(local_step("provision-dormant-ga4-roles",ADMIN,23))
    entries += [Step("proposal-"+n.removesuffix(".proposal.sql"),a,"proposal",h,23,"internal/db/"+n) for n,h,a in GA4_PROPOSALS]
    entries.append(local_step("final-dormant-catalog",ADMIN,23))
    need(len({x.name for x in entries})==len(entries),"phase identity")
    return tuple(entries)
STEPS=plan()
PLAN_SHA=digest({"scope":SCOPE,"steps":[step.__dict__ for step in STEPS],"initial":sorted(INITIAL),"final":sorted(FINAL),"credentials":sorted(CREDENTIAL_ROLES),"pins":PINS,"installerSourceSha256":sha256(read_regular(ROOT,"deploy/smarton/customer_strategy_ga4_install_review.py")).hexdigest()})

def source_text(step):
    raw=read_regular(ROOT,step.path)
    need(sha256(raw).hexdigest()==step.pin,"proposal source pin")
    text=raw.decode("utf-8")
    # All pinned sources have precisely one outer transaction, including the
    # three historical BEGIN;SET LOCAL same-line wrappers.
    need(len(re.findall(r"^BEGIN;",text,re.M))==1 and len(re.findall(r"^COMMIT;\s*$",text,re.M))==1 and
         re.search(r"^COMMIT;\s*\Z",text,re.M),"proposal transaction wrapper")
    return re.sub(r"^COMMIT;\s*\Z","",re.sub(r"^BEGIN;","",text,count=1,flags=re.M),count=1,flags=re.M)
def source_check():
    for p,h in PINS.items():need(blob(read_regular(ROOT,p))==h,"operator dependency pin")
    all_sql=list(_PLAN)+[("019_profile","019_profile_up.sql",PROFILE_PIN),("020_ga4_customer","020_ga4_customer_up.sql",GA4_PIN)]+list(A13_PLAN)+[("024_a13_ga4_source_lineage","024_a13_ga4_source_lineage.proposal.sql",A13_SOURCE_PIN)]
    for _,n,h in all_sql:need(sha256(read_regular(ROOT,"internal/db/"+n)).hexdigest()==h,"canonical source pin")
    for s in STEPS:
        if s.kind=="proposal":source_text(s)

def local_identity(db,actor):
    r=db.execute("""SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL,
      inet_server_addr() IS NULL,current_setting('listen_addresses'),current_setting('server_version_num')::int,
      current_setting('password_encryption'),current_setting('log_statement'),current_setting('log_min_error_statement'),
      current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error'),
      rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication
      FROM pg_roles WHERE rolname=current_user""").fetchone()
    need(r is not None and r[:6]==(DB,actor,actor,True,True,"") and 160000<=r[6]<170000
         and r[7:12]==("scram-sha-256","none","panic","0","0"),"private local PG16")
    if actor==ADMIN:
        need(r[12] is True,"admin principal")
        paths=db.execute("SELECT current_setting('data_directory'),current_setting('hba_file'),current_setting('ident_file')").fetchone()
        root="/var/lib/postgresql/data/pgdata"
        need(paths==(root,root+"/pg_hba.conf",root+"/pg_ident.conf"),"fresh prospective paths")
        rules=db.execute("""SELECT type,database,user_name,address,auth_method,options,error
             FROM pg_hba_file_rules ORDER BY line_number""").fetchall()
        need(len(rules)==4 and rules[0]==("local",[DB],[ADMIN],None,"peer",["map=prospective_schema"],None)
             and all(x[4]=="reject" and x[6] is None for x in rules[1:]),"single local admin peer HBA")
        need(db.execute("SELECT map_name,sys_name,pg_username,error FROM pg_ident_file_mappings ORDER BY line_number").fetchall()==
             [("prospective_schema","postgres",ADMIN,None)],"private admin peer map")
    else:need(actor==OWNER and r[12:]==(False,False,False,False,False,False),"schema owner principal")
    need(db.execute("SELECT pg_my_temp_schema()=0").fetchone()==(True,),"no temp schema")

def catalog(db):
    # Stable schema/ACL/role fingerprint only; no table data, raw password,
    # token, credential, runtime request, actual customer or provider fields.
    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
    ns="n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,3)<>'pg_'"
    queries=[
      ("namespaces",f"SELECT n.nspname,pg_get_userbyid(n.nspowner),n.nspacl::text FROM pg_namespace n WHERE {ns} ORDER BY 1"),
      ("relations",f"""SELECT n.nspname,c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relacl::text,c.relrowsecurity,c.relforcerowsecurity,c.relpersistence
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {ns} ORDER BY 1,2"""),
      ("columns",f"""SELECT n.nspname,c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,a.attacl::text,
        pg_get_expr(d.adbin,d.adrelid) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
        WHERE {ns} AND a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2,3"""),
      ("functions",f"""SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),p.prosrc,p.proacl::text,
        p.proconfig::text,p.prosecdef,p.provolatile,p.prokind,p.proparallel,pg_get_userbyid(p.proowner),
        CASE WHEN p.prokind='a' THEN NULL ELSE pg_get_functiondef(p.oid) END FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE {ns} ORDER BY 1,2,3"""),
      ("constraints",f"""SELECT n.nspname,c.conname,c.conrelid::regclass::text,pg_get_constraintdef(c.oid)
        FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace WHERE {ns} ORDER BY 1,2,3"""),
      ("indexes",f"""SELECT n.nspname,c.relname,x.relname,i.indisunique,i.indisvalid,pg_get_indexdef(i.indexrelid)
        FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_class x ON x.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {ns} ORDER BY 1,2,3"""),
      ("types",f"""SELECT n.nspname,t.typname,t.typtype,pg_get_userbyid(t.typowner),t.typacl::text,t.typnotnull,
        t.typbasetype::regtype::text, t.typdefault, e.enumlabel,e.enumsortorder
        FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace LEFT JOIN pg_enum e ON e.enumtypid=t.oid
        WHERE {ns} ORDER BY 1,2,10"""),
      ("policies",f"""SELECT n.nspname,c.relname,p.polname,p.polcmd,p.polroles::text,p.polpermissive,
        pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {ns} ORDER BY 1,2,3"""),
      ("triggers",f"""SELECT n.nspname,c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid)
        FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {ns} AND NOT t.tgisinternal ORDER BY 1,2,3"""),
      ("roles","""SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,
        rolvaliduntil::text,rolconfig::text,has_database_privilege(oid,current_database(),'CONNECT')
        FROM pg_roles WHERE left(rolname,3)<>'pg_' ORDER BY 1"""),
      ("role_members","""SELECT pg_get_userbyid(roleid),pg_get_userbyid(member),admin_option,inherit_option,set_option
        FROM pg_auth_members ORDER BY 1,2"""),
      ("role_settings","SELECT setdatabase::text,pg_get_userbyid(setrole),setconfig::text FROM pg_db_role_setting ORDER BY 1,2"),
      ("default_acl","SELECT pg_get_userbyid(defaclrole),defaclnamespace::regnamespace::text,defaclobjtype,defaclacl::text FROM pg_default_acl ORDER BY 1,2,3"),
      ("db_acl","SELECT datname,pg_get_userbyid(datdba),datacl::text FROM pg_database WHERE datname=current_database()"),
      ("extensions","SELECT extname,extversion,extnamespace::regnamespace::text,pg_get_userbyid(extowner) FROM pg_extension ORDER BY 1"),
    ]
    data=[(name,db.execute(query).fetchall()) for name,query in queries]
    if db.execute("SELECT to_regclass('snapshot_v1.schema_migrations') IS NOT NULL").fetchone()==(True,):
        data.append(("canonical",db.execute("SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()))
    return digest(data)
def history(db):
    if db.execute("SELECT to_regclass('snapshot_v1.schema_migrations') IS NOT NULL").fetchone()!=(True,):return ()
    return tuple(db.execute("SELECT version,sha256 FROM snapshot_v1.schema_migrations ORDER BY version").fetchall())
def history_is(db,count):
    return history(db)==CANONICAL_PINS[:count]

def marker(db,nonce,pw,actor):
    row=db.execute("SELECT scope,nonce_sha256,plan_sha256,system_identifier FROM "+SCHEMA+".marker").fetchall()
    need(len(row)==1 and row[0][:3]==(SCOPE,nonce,PLAN_SHA),"fresh cluster commitment")
    if actor==ADMIN:need(db.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()==(row[0][3],),"cluster system identity")
    need(db.execute("SELECT role,password_sha256 FROM "+SCHEMA+".credential_commitment ORDER BY role").fetchall()==
        [(r,sha256(pw[r].encode()).hexdigest()) for r in sorted(CREDENTIAL_ROLES)],"credential commitment")
    # Sole trusted local schema owner may append/read journal rows; no ordinary
    # reader, credential writer, worker, or peer can access this schema.
    need(db.execute("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=%s AND c.relkind='r' AND c.relname IN ('marker','credential_commitment','journal')
        AND pg_get_userbyid(c.relowner)=%s""",(SCHEMA,ADMIN)).fetchone()==(3,),"journal ownership")
    need(db.execute("""SELECT NOT has_table_privilege('snapshot_owner',%s,'UPDATE,DELETE,TRUNCATE') AND
          has_table_privilege('snapshot_owner',%s,'INSERT') AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE left(r.rolname,3)<>'pg_' AND r.rolname NOT IN (%s,%s)
            AND has_schema_privilege(r.oid,%s,'USAGE,CREATE'))""",(SCHEMA+".journal",SCHEMA+".journal",ADMIN,OWNER,SCHEMA)).fetchone()==(True,),"journal restricted")
def journal(db):
    rows=db.execute("SELECT ordinal,event,phase,actor,source_sha256,catalog_sha256 FROM "+SCHEMA+".journal ORDER BY ordinal,CASE event WHEN 'intent' THEN 0 ELSE 1 END").fetchall()
    complete=[];pending=None
    for idx,event,name,actor,pin,cat in rows:
        need(type(idx) is int and 0<=idx<len(STEPS) and idx==len(complete) and HEX.fullmatch(cat),"journal prefix")
        step=STEPS[idx]
        need((name,actor,pin)==(step.name,step.actor,step.pin),"journal source drift")
        if event=="intent":
            need(pending is None and (not complete or cat==complete[-1][5]),"journal intent chain")
            pending=(idx,event,name,actor,pin,cat)
        elif event=="complete":
            need(pending is not None and pending[0]==idx,"journal completion without intent")
            complete.append((idx,event,name,actor,pin,cat));pending=None
        else:raise Rejected("journal event")
    if pending is not None:need(STEPS[pending[0]].kind=="canonical","unexpected atomic pending")
    return complete,pending
def append(db,i,event,cat):
    s=STEPS[i]
    db.execute("INSERT INTO "+SCHEMA+".journal VALUES(%s,%s,%s,%s,%s,%s)",(i,event,s.name,s.actor,s.pin,cat))

def role_create(db,role,password=None):
    from psycopg import sql
    db.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
def grant_connect(db,role):
    from psycopg import sql
    db.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
def retire(db,role):
    from psycopg import sql
    db.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(role)))
    db.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))

def bootstrap(db,nonce,pw):
    with db.transaction():
        local_identity(db,ADMIN)
        if db.execute("SELECT to_regnamespace(%s) IS NOT NULL",(SCHEMA,)).fetchone()==(True,):
            marker(db,nonce,pw,ADMIN);complete,pending=journal(db)
            need(bool(complete) and pending is None and catalog(db)==complete[-1][5],"existing phase catalog")
            if len(complete)==len(STEPS):terminal(db,pw)
            return {"alreadyComplete":True,"next":STEPS[len(complete)].name if len(complete)<len(STEPS) else None,"completed":len(complete),"production":False}
        need(db.execute("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database()").fetchone()==(ADMIN,),"fresh database owner")
        need(db.execute("""SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('public','pg_catalog','pg_toast','information_schema')
          AND left(nspname,3)<>'pg_'""").fetchall()==[],"fresh schemas")
        need(db.execute("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").fetchone()==(0,),"fresh public catalog")
        need(db.execute("SELECT rolname FROM pg_roles WHERE left(rolname,3)<>'pg_' ORDER BY 1").fetchall()==[(ADMIN,)],"fresh cluster role inventory")
        for role in sorted(INITIAL):role_create(db,role,pw.get(role) if role in CUSTOMER_ROLES else None)
        db.execute("REVOKE ALL ON DATABASE smarton FROM PUBLIC")
        for role in sorted(PRE_CANONICAL_CUSTOMER_ROLES|{OWNER}):grant_connect(db,role)
        db.execute("ALTER DATABASE smarton OWNER TO snapshot_owner")
        # Actual local peer authenticated; the temporary initdb admin password
        # must not persist even in this closed installation schema.
        db.execute("ALTER ROLE smarton_admin PASSWORD NULL")
        db.execute("CREATE SCHEMA "+SCHEMA+" AUTHORIZATION smarton_admin")
        db.execute("REVOKE ALL ON SCHEMA "+SCHEMA+" FROM PUBLIC")
        db.execute("CREATE TABLE "+SCHEMA+".marker(singleton boolean PRIMARY KEY CHECK(singleton),scope text NOT NULL,nonce_sha256 text NOT NULL,plan_sha256 text NOT NULL,system_identifier text NOT NULL)")
        db.execute("CREATE TABLE "+SCHEMA+".credential_commitment(role text PRIMARY KEY,password_sha256 text NOT NULL)")
        db.execute("CREATE TABLE "+SCHEMA+".journal(ordinal int NOT NULL,event text NOT NULL CHECK(event IN ('intent','complete')),phase text NOT NULL,actor text NOT NULL,source_sha256 text NOT NULL,catalog_sha256 text NOT NULL,PRIMARY KEY(ordinal,event))")
        db.execute("REVOKE ALL ON ALL TABLES IN SCHEMA "+SCHEMA+" FROM PUBLIC")
        db.execute("GRANT USAGE ON SCHEMA "+SCHEMA+" TO snapshot_owner")
        db.execute("GRANT SELECT ON ALL TABLES IN SCHEMA "+SCHEMA+" TO snapshot_owner")
        db.execute("GRANT INSERT ON "+SCHEMA+".journal TO snapshot_owner")
        system=db.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()[0]
        db.execute("INSERT INTO "+SCHEMA+".marker VALUES(true,%s,%s,%s,%s)",(SCOPE,nonce,PLAN_SHA,system))
        for role in sorted(CREDENTIAL_ROLES):
            db.execute("INSERT INTO "+SCHEMA+".credential_commitment VALUES(%s,%s)",(role,sha256(pw[role].encode()).hexdigest()))
        cat=catalog(db);append(db,0,"intent",cat);append(db,0,"complete",cat)
        marker(db,nonce,pw,ADMIN)
    return {"alreadyComplete":False,"next":STEPS[1].name,"completed":1,"production":False}

def canonical_action(db,s,pw):
    if s.name=="canonical-018":migrate(db,expected_database=DB)
    elif s.name=="canonical-019":migrate_profile(db,expected_database=DB,expected_admin=ADMIN,passwords={r:pw[r] for r in PROFILE_TEMP|{"profile_reader"}})
    elif s.name=="canonical-020":migrate_ga4_customer(db,expected_database=DB,expected_admin=ADMIN,password=pw["ga4_customer_reader"])
    elif s.name=="canonical-021-023":migrate_a13(db,expected_database=DB,expected_admin=ADMIN,passwords={r:pw[r] for r in A13_DEFERRED})
    elif s.name=="canonical-024":migrate_a13_source(db,expected_database=DB,expected_admin=ADMIN)
    elif s.name=="verify-024-owner":verify_a13_source(db,expected_database=DB)
    else:raise Rejected("invalid canonical action")

def terminal(db,pw):
    need(history_is(db,23),"canonical terminal history")
    need(db.execute("SELECT rolpassword IS NULL FROM pg_authid WHERE rolname=%s",(ADMIN,)).fetchone()==(True,),"bootstrap admin credential retired")
    rows=db.execute("""SELECT r.rolname,r.rolpassword,r.rolcanlogin=(r.rolname<>'profile_owner') AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
      has_database_privilege(r.oid,'smarton','CONNECT'),NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      FROM pg_authid r WHERE left(r.rolname,3)<>'pg_' AND r.rolname<>%s ORDER BY r.rolname""",(ADMIN,)).fetchall()
    need([r[0] for r in rows]==sorted(FINAL),"terminal exact role set")
    for role,verifier,unpriv,connect,nomember in rows:
        need(unpriv and nomember and connect==(role in CUSTOMER_ROLES or role==OWNER),"terminal role flags")
        need(scram_matches(verifier,pw[role]) if role in CUSTOMER_ROLES else verifier is None,"terminal scoped credentials")
    guard=read_regular(ROOT,"deploy/smarton/customer_strategy_ga4_dormant_catalog_review.sql").decode()
    need(db.execute(guard).fetchone()==(True,),"combined dormant GA4 guard")
    need(db.execute("""SELECT (SELECT count(*) FROM snapshot_v1.ga4_core_consent_challenge),
       (SELECT count(*) FROM snapshot_v1.ga4_core_execution_run),(SELECT count(*) FROM snapshot_v1.production_dispatch),
       (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.customer_session)""").fetchone()==(0,0,0,0,0),"no customer or execution")
def atomic_action(db,s,pw):
    from psycopg import sql
    if s.kind=="proposal":
        db.execute(source_text(s),prepare=False);db.execute("RESET ROLE")
    elif s.name=="retire-profile-temporary-roles":
        for r in sorted(PROFILE_TEMP):retire(db,r)
    elif s.name=="retire-a13-and-provision-strategy-roles":
        for r in sorted(A13_TEMP):retire(db,r)
        for r in sorted(EXTRA):role_create(db,r)
        for r in sorted(ZERO_PARAMETER_LOGGING):
            for key in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                db.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(r),sql.Identifier(key)))
    elif s.name=="provision-dormant-ga4-roles":
        for r in sorted(GA4-{"ga4_observation_writer"}):role_create(db,r)
    elif s.name=="final-dormant-catalog":terminal(db,pw)
    else:raise Rejected("invalid atomic phase")

def canonical_recovery_shape(db,s):
    # Pending intent with a committed canonical phase is only resumed after
    # the exact built-in migration verifies its current canonical catalog.
    # No unrelated schemas or roles may have appeared.
    names={r[0] for r in db.execute("SELECT nspname FROM pg_namespace WHERE left(nspname,3)<>'pg_' AND nspname NOT IN ('information_schema','public')")}
    expected={SCHEMA,"snapshot_v1"}
    if s.canonical_count>=18:expected.add("profile_v1")
    need(names==expected,"canonical recovery schema shape")
    role_names={r[0] for r in db.execute("SELECT rolname FROM pg_roles WHERE left(rolname,3)<>'pg_'")}
    roles=set(INITIAL)|{ADMIN}
    if s.canonical_count>=18:roles|=PROFILE_TEMP|{"profile_reader","profile_owner"}
    if s.canonical_count>=19:roles.add("ga4_customer_reader")
    if s.canonical_count>=22:roles|=A13_DEFERRED
    need(role_names==roles,"canonical recovery role shape")

def execute_step(db,i,nonce,pw,*,atomic=atomic_action):
    s=STEPS[i]
    if s.kind=="canonical":
        with db.transaction():
            local_identity(db,s.actor);marker(db,nonce,pw,s.actor);complete,pending=journal(db)
            need(len(complete)==i,"canonical next phase")
            current=catalog(db)
            if pending is None:
                need(current==complete[-1][5] and history_is(db,STEPS[i-1].canonical_count),"canonical prior catalog")
                append(db,i,"intent",current)
            else:
                need(pending[0]==i,"pending canonical phase")
                if current!=pending[5]:
                    need(history_is(db,s.canonical_count),"pending canonical unknown outcome")
                    canonical_recovery_shape(db,s)
        canonical_action(db,s,pw)
        with db.transaction():
            local_identity(db,s.actor);marker(db,nonce,pw,s.actor);complete,pending=journal(db)
            need(len(complete)==i and pending is not None and pending[0]==i and history_is(db,s.canonical_count),"canonical completion")
            canonical_recovery_shape(db,s)
            append(db,i,"complete",catalog(db))
    else:
        with db.transaction():
            local_identity(db,s.actor);marker(db,nonce,pw,s.actor);complete,pending=journal(db)
            need(len(complete)==i and pending is None and catalog(db)==complete[-1][5] and history_is(db,STEPS[i-1].canonical_count),"atomic prior catalog")
            append(db,i,"intent",complete[-1][5])
            db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='90s'")
            atomic(db,s,pw)
            need(db.execute("SELECT current_user,session_user").fetchone()==(s.actor,s.actor) and history_is(db,s.canonical_count),"atomic phase identity/history")
            append(db,i,"complete",catalog(db))

def run_group(db,start,nonce,pw,*,connections=None):
    step_names=[s.name for s in STEPS];need(start in step_names and start!="bootstrap","phase choice")
    start_index=step_names.index(start);actor=STEPS[start_index].actor
    need(start_index==1 or STEPS[start_index-1].actor!=actor,"group boundary")
    end=start_index
    while end<len(STEPS) and STEPS[end].actor==actor:end+=1
    with db.transaction():
        local_identity(db,actor);db.execute("SET LOCAL lock_timeout='5s'");db.execute("SELECT pg_advisory_lock(%s)",(LOCK,))
    try:
        with db.transaction():
            marker(db,nonce,pw,actor);complete,pending=journal(db)
            current=len(complete)
            if current>=end:
                need(pending is None and catalog(db)==complete[-1][5],"completed group drift")
                if current==len(STEPS) and actor==ADMIN:terminal(db,pw)
                return {"alreadyComplete":True,"completed":current,"next":STEPS[current].name if current<len(STEPS) else None,"production":False}
            need(start_index<=current<end,"group out of order")
        for i in range(current,end):
            # Some exact reviewed proposals create transaction-scoped temp
            # tables. PostgreSQL retains the temp namespace for a session
            # after their commit/drop. Keep the independent coordinator
            # session lock, but each actual phase receives a fresh peer
            # connection. Never weaken the temp-schema boundary.
            if connections is None:execute_step(db,i,nonce,pw)
            else:
                with connections() as fresh:execute_step(fresh,i,nonce,pw)
        return {"alreadyComplete":False,"completed":end,"next":STEPS[end].name if end<len(STEPS) else None,"production":False}
    finally:
        if db.info.transaction_status.name!="IDLE":db.rollback()
        with db.transaction():db.execute("SELECT pg_advisory_unlock(%s)",(LOCK,))

def main():
    import psycopg
    need(os.environ.get("SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")=="1" and len(sys.argv)==2,"isolated schema review approval")
    need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(UID,UID,UID,UID),"local schema OS peer")
    need(not any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_","GOOGLE_")) for k in os.environ),"forbidden environment")
    st=Path(SOCKET+"/.s.PGSQL.5432").lstat()
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid==UID,"private local postgres socket")
    source_check();nonce,pw=parse(sys.stdin.buffer.read(16385));phase=sys.argv[1]
    steps={s.name:s for s in STEPS}
    need(phase in steps,"phase choice")
    def connection():
        return psycopg.connect(host=SOCKET,port=5432,dbname=DB,user=steps[phase].actor,sslmode="disable",connect_timeout=5,autocommit=False,
                              application_name="smarton-prospective-schema-review")
    with connection() as db:
        if phase=="bootstrap":
            with db.transaction():
                local_identity(db,ADMIN);db.execute("SET LOCAL lock_timeout='5s'");db.execute("SELECT pg_advisory_lock(%s)",(LOCK,))
            try:result=bootstrap(db,nonce,pw)
            finally:
                with db.transaction():db.execute("SELECT pg_advisory_unlock(%s)",(LOCK,))
        else:result=run_group(db,phase,nonce,pw,connections=connection)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        # Only fixed own reasons or SQLSTATE, never raw driver/SQL diagnostics.
        reason=str(exc) if isinstance(exc,Rejected) and re.fullmatch(r"[a-zA-Z0-9 _-]{1,80}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _-]{1,80}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
