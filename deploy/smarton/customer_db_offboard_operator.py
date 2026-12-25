"""Fresh review-only offboarding local install and one-shot peer authorities.
No provider, public endpoint, raw session access or network DB credential.
"""
from hashlib import sha256
import json,os,re,stat,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from deploy.smarton.customer_db_vault_operator import scope,need,unique
PIN='cdcf4a67afb3e847a356f7f10e01a6df46cb90d61df3e38d5a9341481712b7f9'
BODY='0fbee5278f54bf8132a7895c800b1f951e3e5a7f238760be0b372db9f9c43a0e'
ACTORS={'approve':('customer_offboard_approver',1181),'execute':('customer_offboard_runtime',1182),'audit':('customer_offboard_auditor',1183)}
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)

def exact_catalog(db):
    need(db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner),encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.provolatile::text,
        COALESCE(cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',false),
        has_function_privilege('customer_offboard_runtime',p.oid,'EXECUTE'),NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_offboard_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
        FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.offboard_approved_customer(bytea,text,text)')""").fetchone()==(True,'snapshot_owner',BODY,'v',True,True,True),'exact-offboard-function')

def install(db,nonce):
    from psycopg import sql
    raw=(ROOT/'internal/db/customer_offboard_v1.proposal.sql').read_bytes();need(sha256(raw).hexdigest()==PIN,'offboard-sql-pin')
    text=raw.decode();need(text.count('\nBEGIN;\n')==1 and text.endswith('\nCOMMIT;\n'),'offboard-sql-wrapper');text=text.replace('\nBEGIN;\n','\n',1).removesuffix('\nCOMMIT;\n')
    with db.transaction():
        scope(db,'smarton_admin',sha256(bytes.fromhex(nonce)).hexdigest())
        need(db.execute('SELECT count(*) FROM smarton_customer_boundary.vault_access_review_ledger').fetchone()==(1,),'vault-access-first')
        roles=[r for r,_ in ACTORS.values()]
        present=db.execute('SELECT rolname FROM pg_roles WHERE rolname=ANY(%s)',(roles,)).fetchall()
        existing=db.execute("SELECT to_regclass('smarton_customer_boundary.offboard_review_ledger') IS NOT NULL").fetchone()==(True,)
        if existing:
            need(len(present)==3 and db.execute('SELECT sql_sha256 FROM smarton_customer_boundary.offboard_review_ledger').fetchall()==[(PIN,)],'offboard-existing-ledger');exact_catalog(db)
            return False
        need(not present,'offboard-role-not-fresh')
        for role in roles:
            db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL').format(sql.Identifier(role)))
            db.execute(sql.SQL('GRANT CONNECT ON DATABASE smarton TO {}').format(sql.Identifier(role)))
        db.execute('SET LOCAL ROLE snapshot_owner');db.execute(text,prepare=False);db.execute('RESET ROLE');db.execute('SET LOCAL search_path=pg_catalog,pg_temp');exact_catalog(db)
        db.execute('CREATE TABLE smarton_customer_boundary.offboard_review_ledger(sql_sha256 text PRIMARY KEY CHECK(length(sql_sha256)=64))');db.execute('REVOKE ALL ON smarton_customer_boundary.offboard_review_ledger FROM PUBLIC');db.execute('INSERT INTO smarton_customer_boundary.offboard_review_ledger VALUES(%s)',(PIN,))
    return True

def read_actor(uid):
    dfd=os.open('/run/customer-offboard',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(dfd);need((st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o550) and set(os.listdir(dfd))=={'approval.json'},'actor-directory')
        fd=os.open('approval.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        try:
            st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o440) and st.st_nlink==1 and 0<st.st_size<=4096,'actor-file')
            raw=os.read(fd,4097);need(len(raw)==st.st_size,'actor-file-size')
        finally:os.close(fd)
    finally:os.close(dfd)
    p=json.loads(raw,object_pairs_hook=unique);need(type(p) is dict and set(p)=={'version','tenant','subject','approvalDigest','expiresAt'} and type(p['version']) is int and p['version']==1,'plan-shape')
    def label(s):return type(s) is str and 1<=len(s.encode())<=256 and s.strip()==s and not any(ord(c)<32 or 127<=ord(c)<=159 for c in s)
    need(label(p['tenant']) and label(p['subject']) and type(p['approvalDigest']) is str and HEX.fullmatch(p['approvalDigest']) and type(p['expiresAt']) is int and time.time()<p['expiresAt']<=time.time()+600,'plan-scope')
    return p

def operate(db,mode,p):
    role=ACTORS[mode][0];d=bytes.fromhex(p['approvalDigest']);t,s=p['tenant'],p['subject']
    with db.transaction():
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp");db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='10s'")
        identity=db.execute("""SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL,inet_server_addr() IS NULL,rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
        FROM pg_roles r WHERE rolname=current_user""").fetchone()
        need(identity==('smarton',role,role,True,True,True,True),'actor-peer-identity')
        if mode=='approve':
            db.execute('INSERT INTO snapshot_v1.customer_offboard_approval(approval_digest,tenant_id,subject,expires_at) VALUES(%s,%s,%s,to_timestamp(%s))',(d,t,s,p['expiresAt']));return {'approved':True}
        if mode=='execute':return {'offboarded':db.execute('SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)',(d,t,s)).fetchone()==(True,)}
        row=db.execute('SELECT count(*) FROM snapshot_v1.customer_offboard_audit WHERE approval_digest=%s AND tenant_id=%s AND subject=%s',(d,t,s)).fetchone();return {'committed':row==(1,)}

def main():
    import psycopg
    need(len(sys.argv)==2 and sys.argv[1] in ('install',*ACTORS),'mode');mode=sys.argv[1];uid=1176 if mode=='install' else ACTORS[mode][1]
    need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(uid,uid,uid,uid) and os.environ.get('SMARTON_OFFBOARD_OPERATOR_APPROVED')=='1' and os.environ.get('SMARTON_OFFBOARD_OPERATOR_ACTION')==mode,'operator-approval')
    role='smarton_admin' if mode=='install' else ACTORS[mode][0]
    with psycopg.connect(host='/var/run/postgresql',port=5432,dbname='smarton',user=role,connect_timeout=5,sslmode='disable',autocommit=False) as db:
        if mode=='install':
            raw=sys.stdin.buffer.read(513);need(0<len(raw)<=512,'installer-input');p=json.loads(raw,object_pairs_hook=unique);need(type(p) is dict and set(p)=={'version','clusterNonce'} and type(p['version']) is int and p['version']==1 and type(p['clusterNonce']) is str and HEX.fullmatch(p['clusterNonce']),'installer-scope')
            result={'installed':install(db,p['clusterNonce'])}
        else:result=operate(db,mode,read_actor(uid))
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception:print('customer offboarding operator rejected',file=sys.stderr);raise SystemExit(1)
