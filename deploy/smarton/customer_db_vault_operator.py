"""Review-only separate fresh customer vault phases; network reader roles unchanged."""
import hashlib,json,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from deploy.smarton.customer_db_business_operator import (need,unique,MARKER_SCOPE,EXPECTED_HISTORY,history,scram_matches,POSTGRES_UID)
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from internal.db.profile_migration import _combined
PIN='ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7'
BODY='4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3'
ADMIN_UID=1176
LOCAL_ACTORS=('vault_admin_issuer','vault_admin_revoker','vault_audit_reviewer','owner_spend_approver')
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)

def scope(conn,role,digest):
    row=conn.execute("""SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL,inet_server_addr() IS NULL,
       current_setting('listen_addresses'),current_setting('server_version_num')::int/10000,current_setting('password_encryption'),
       current_setting('log_statement'),current_setting('log_min_error_statement'),r.rolsuper
       FROM pg_roles r WHERE rolname=current_user""").fetchone()
    need(row==('smarton',role,role,True,True,'',16,'scram-sha-256','none','panic',role=='smarton_admin'),'private-phase')
    need(conn.execute('SELECT scope,nonce_sha256 FROM smarton_customer_boundary.local_operator_marker').fetchall()==[(MARKER_SCOPE,digest)],'fresh-cluster')
    need(tuple((v,h) for v,h,_ in history(conn))==EXPECTED_HISTORY,'canonical-history')
    conn.execute("SET LOCAL lock_timeout='5s'");conn.execute("SET LOCAL statement_timeout='30s'")
    conn.execute('SELECT pg_advisory_xact_lock(7162857602340997)')

def exact_function(conn):
    rows=conn.execute("""SELECT p.prosecdef,p.provolatile,pg_get_userbyid(p.proowner),encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
      has_function_privilege('vault_writer',p.oid,'EXECUTE'),NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
      WHERE a.grantee<>p.proowner AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname='vault_writer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname='vault_enrollment_binding'""").fetchall()
    need(rows==[(True,'v','snapshot_owner',BODY,True,True,True)],'exact-binding-catalog')

def schema(conn,digest):
    raw=(ROOT/'internal/db/vault_enrollment_binding.proposal.sql').read_bytes()
    need(hashlib.sha256(raw).hexdigest()==PIN,'vault-source-pin')
    text=raw.decode('utf-8');need(text.count('\nBEGIN;\n')==1 and text.endswith('\nCOMMIT;\n'),'source-wrapper')
    text=text.replace('\nBEGIN;\n','\n',1).removesuffix('\nCOMMIT;\n')
    with conn.transaction():
        scope(conn,'snapshot_owner',digest)
        if conn.execute("SELECT to_regclass('snapshot_v1.vault_enrollment_review_ledger') IS NOT NULL").fetchone()==(True,):
            need(conn.execute('SELECT source_sha256 FROM snapshot_v1.vault_enrollment_review_ledger').fetchall()==[(PIN,)],'vault-schema-ledger');exact_function(conn)
            return {'applied':False,'sourcePinned':True,'canonicalPromotion':False}
        conn.execute(text,prepare=False)
        conn.execute('CREATE TABLE snapshot_v1.vault_enrollment_review_ledger(source_sha256 text PRIMARY KEY CHECK(length(source_sha256)=64))')
        conn.execute('REVOKE ALL ON snapshot_v1.vault_enrollment_review_ledger FROM PUBLIC')
        conn.execute('INSERT INTO snapshot_v1.vault_enrollment_review_ledger VALUES(%s)',(PIN,));exact_function(conn)
    return {'applied':True,'sourcePinned':True,'canonicalPromotion':False}

def admin(conn,digest,password):
    from psycopg import sql
    roles={'vault_writer',*LOCAL_ACTORS}
    with conn.transaction():
        scope(conn,'smarton_admin',digest);exact_function(conn)
        need(conn.execute('SELECT source_sha256 FROM snapshot_v1.vault_enrollment_review_ledger').fetchall()==[(PIN,)],'vault-schema-ledger')
        rows=conn.execute("""SELECT rolname,rolpassword,rolcanlogin,NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
          NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),has_database_privilege(r.oid,'smarton','CONNECT')
          FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(sorted(roles),)).fetchall()
        need(len(rows)==len(roles) and all(r[2:5]==(True,True,True) for r in rows),'role-attributes')
        existing=conn.execute("SELECT to_regclass('smarton_customer_boundary.vault_access_review_ledger') IS NOT NULL").fetchone()==(True,)
        for role,verifier,_,_,_,connect in rows:
            if existing:need(connect is True and (scram_matches(verifier,password) if role=='vault_writer' else verifier is None),'vault-access-drift')
            else:need(verifier is None and connect is False,'vault-role-not-dormant')
        reader_verifiers=conn.execute('SELECT rolpassword FROM pg_authid WHERE rolname=ANY(%s)',(sorted(CUSTOMER_ROLES),)).fetchall()
        need(len(reader_verifiers)==len(CUSTOMER_ROLES) and all(type(v) is str and v.startswith('SCRAM-SHA-256$4096:') and not scram_matches(v,password) for (v,) in reader_verifiers),'distinct-vault-password')
        if existing:
            need(conn.execute('SELECT source_sha256,actor_count FROM smarton_customer_boundary.vault_access_review_ledger').fetchall()==[(PIN,4)],'access-ledger')
            return {'applied':False,'writerNetworkRole':1,'localPeerActors':4,'readerRoleCount':len(CUSTOMER_ROLES)}
        conn.execute(sql.SQL('ALTER ROLE vault_writer PASSWORD {}').format(sql.Literal(password)))
        for role in sorted(roles):conn.execute(sql.SQL('GRANT CONNECT ON DATABASE smarton TO {}').format(sql.Identifier(role)))
        conn.execute('CREATE TABLE smarton_customer_boundary.vault_access_review_ledger(source_sha256 text PRIMARY KEY CHECK(length(source_sha256)=64),actor_count integer CHECK(actor_count=4))')
        conn.execute('REVOKE ALL ON smarton_customer_boundary.vault_access_review_ledger FROM PUBLIC')
        conn.execute('INSERT INTO smarton_customer_boundary.vault_access_review_ledger VALUES(%s,4)',(PIN,))
    return {'applied':True,'writerNetworkRole':1,'localPeerActors':4,'readerRoleCount':len(CUSTOMER_ROLES)}

def main():
    import psycopg
    need(len(sys.argv)==2 and sys.argv[1] in ('vault-schema','vault-admin'),'phase');phase=sys.argv[1]
    uid=POSTGRES_UID if phase=='vault-schema' else ADMIN_UID
    need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(uid,uid,uid,uid) and os.environ.get('SMARTON_VAULT_OPERATOR_APPROVED')=='1' and os.environ.get('SMARTON_VAULT_OPERATOR_ACTION')==phase,'operator-identity')
    raw=sys.stdin.buffer.read(4097);need(0<len(raw)<=4096,'input-length');v=json.loads(raw,object_pairs_hook=unique)
    need(type(v) is dict and set(v)==({'clusterNonce','version'} if phase=='vault-schema' else {'clusterNonce','version','writerPassword'}) and type(v['version']) is int and v['version']==1 and type(v['clusterNonce']) is str and HEX.fullmatch(v['clusterNonce']),'input-shape')
    digest=hashlib.sha256(bytes.fromhex(v['clusterNonce'])).hexdigest();password=v.get('writerPassword')
    if phase=='vault-admin':need(type(password) is str and HEX.fullmatch(password) and password!=v['clusterNonce'],'writer-secret')
    role='snapshot_owner' if phase=='vault-schema' else 'smarton_admin'
    with psycopg.connect(host='/var/run/postgresql',port=5432,dbname='smarton',user=role,connect_timeout=5,sslmode='disable',autocommit=False) as conn:
        report=schema(conn,digest) if phase=='vault-schema' else admin(conn,digest,password)
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception:print('customer vault operator rejected',file=sys.stderr);raise SystemExit(1)
