"""Owner-local onboarding only; production CLI remains untouched."""
import json, os, stat, sys, time, re, socket, ssl, struct
from pathlib import Path
from hashlib import sha256
import psycopg
from entry import profile_secret
from onboard_customer import request_digests, ROLE
from internal.db import owner_local_074 as local
from internal.db.role_release_review import canonical, digest
ROOT=Path('/app')
CA=Path('/run/local-077-public/ca.pem')
POLICY=Path('/run/local-077-public/policy.json')
REQUEST=Path('/run/local-077-public/request.json')
MARKER=Path('/run/local-077-public/cluster.json')
ACTOR=Path('/run/local-077-actor')
ADMIN=Path('/run/local-077-admin')
RECEIPT=ACTOR/'attestation.json'
FILE=(0,65534,0o440)
ROOTFILE=(0,0,0o400)

def need(ok):
    if not ok: raise ValueError('owner-local onboarding HOLD')

def exact_dir(p, owner, names):
    st=p.lstat()
    need(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==owner and {x.name for x in p.iterdir()}==set(names))

def read(path,allowed,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)) in allowed and 0<st.st_size<=limit)
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(limit+1)
        need(len(raw)==st.st_size);return raw
    finally:os.close(fd)

def private_json(raw):
    value=json.loads(raw);need(canonical(value)==raw);return value

def peer_pin():
    with socket.create_connection((local.HOST,5432),timeout=5) as raw:
        raw.sendall(struct.pack('!II',8,80877103));need(raw.recv(1)==b'S')
        ctx=ssl.create_default_context(cafile=str(CA))
        with ctx.wrap_socket(raw,server_hostname=local.HOST) as tls:
            return sha256(tls.getpeercert(binary_form=True)).hexdigest()

def context():
    e=os.environ
    need((e.get('SMARTON_LOCAL_074_ENABLE'),e.get('SMARTON_RUNTIME_PROFILE'),e.get('SMARTON_PROVIDER_MODE'),e.get('SMARTON_DELIVERY_AUTHORIZED'),e.get('SMARTON_GA4_ENABLE'))==('1','local','local_chatgpt','0','0') and not any(k.startswith(('PG','SMARTON_DB_','SMARTON_VAULT')) for k in e))
    exact_dir(CA.parent,(0,65534,0o750),{'ca.pem','policy.json','request.json','cluster.json'})
    ca=read(CA,{FILE},131072);policy=read(POLICY,{FILE},131072);request=read(REQUEST,{FILE},4096);marker=read(MARKER,{FILE},4096)
    value=private_json(marker)
    need(type(value)is dict and set(value)=={'scope','database','host','admin','clusterId','manifest','ledgerSHA256'} and (value.get('scope'),value.get('database'),value.get('host'),value.get('admin'),value.get('manifest'))==('owner-local-disposable',local.DB,local.HOST,local.ADMIN,local.MANIFEST))
    need(type(value['clusterId']) is str and re.fullmatch(r'[1-9][0-9]{9,24}',value['clusterId']) and type(value['ledgerSHA256'])is str and re.fullmatch(r'[a-f0-9]{64}',value['ledgerSHA256']))
    values=request_digests(policy,request)
    details={'scope':'owner-local-onboarding-077','database':local.DB,'host':local.HOST,'clusterId':value['clusterId'],'manifest':local.MANIFEST,'ledgerSHA256':value['ledgerSHA256'],'catalog':local.EXPECTED,'caSHA256':digest(ca),'policySHA256':digest(policy),'requestSHA256':digest(request),'markerSHA256':digest(marker),'approvalSHA256':values[0].hex(),'peerCertificateSHA256':peer_pin()}
    return value,values,details

def connect(role,pw):
    return psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=role,password=pw,sslmode='verify-full',sslrootcert=str(CA),connect_timeout=5,autocommit=False)

def attest(mode,marker,details):
    need(os.geteuid()==0 and not os.path.lexists(ACTOR))
    exact_dir(ADMIN,(0,0,0o700),{'admin-password'})
    password=profile_secret(ADMIN/'admin-password',{ROOTFILE});plan,pins=local.plan_load(ROOT)
    with connect(local.ADMIN,password) as db:
        proof=local.verify(db,plan,pins,marker['clusterId'],marker['ledgerSHA256'])
    need(proof['productionApproved'] is False and proof['catalog']==local.EXPECTED and proof['priorLedgerSHA256']==marker['ledgerSHA256'])
    now=int(time.time());return {**details,'action':mode,'issuedAt':now,'expiresAt':now+90,'productionApproved':False}

def operate(mode,details,values):
    need(os.geteuid()==65534 and os.getegid()==65534 and not os.path.lexists(ADMIN) and not os.path.lexists('/run/local-074-operator') and not os.path.lexists('/run/role-passwords'))
    exact_dir(ACTOR,(0,65534,0o750),{'attestation.json','role-password'})
    r=private_json(read(RECEIPT,{FILE},16384));now=int(time.time())
    need(type(r)is dict and set(r)==set(details)|{'action','issuedAt','expiresAt','productionApproved'} and all(r[k]==v for k,v in details.items()) and r['action']==mode and r['productionApproved'] is False and type(r['issuedAt'])is int and type(r['expiresAt'])is int and r['expiresAt']==r['issuedAt']+90 and r['issuedAt']<=now<=r['expiresAt'])
    role=ROLE[mode];password=profile_secret(ACTOR/'role-password',{FILE})
    with connect(role,password) as db:
        need(db.info.host==local.HOST and db.info.dbname==local.DB and db.info.user==role and db.info.port==5432 and db.info.get_parameters().get('sslmode')=='verify-full' and not db.autocommit and db.info.transaction_status.name=='IDLE')
        with db.transaction():
            db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE');db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
            got=db.execute("""SELECT current_database(),current_user,session_user,
              r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole
              AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication,
              NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
              nullif(current_setting('smarton.tenant',true),'') IS NULL,
              nullif(current_setting('smarton.session_digest',true),'') IS NULL,pg_my_temp_schema()=0,
              (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),current_setting('server_version_num')::int/10000
              FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
            need(got==(local.DB,role,role,True,True,True,True,True,True,16))
            db.execute("SET LOCAL statement_timeout='10s'");db.execute("SET LOCAL lock_timeout='5s'")
            need(int(time.time())<=r['expiresAt'])
            if mode=='approve':
                db.execute("""INSERT INTO snapshot_v1.tenant_onboarding_approval
                 (approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at)
                 VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '9 minutes')""",values)
            else:
                need(db.execute('SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,%s,%s)',values).fetchone()==(True,))
            need(int(time.time())<=r['expiresAt'])
    print('Owner-local '+mode+' committed; no identity or credential printed')

def verify_onboarded(marker,values,details):
    need(os.geteuid()==0 and not os.path.lexists(ACTOR))
    exact_dir(ADMIN,(0,0,0o700),{'admin-password'})
    password=profile_secret(ADMIN/'admin-password',{ROOTFILE});plan,pins=local.plan_load(ROOT)
    with connect(local.ADMIN,password) as db:
        proof=local.verify(db,plan,pins,marker['clusterId'],marker['ledgerSHA256'])
    need(proof['productionApproved'] is False and proof['catalog']==local.EXPECTED and proof['priorLedgerSHA256']==marker['ledgerSHA256'])
    approval,policy,binding,tenant,subject=values
    with connect(local.ADMIN,password) as db:
        local.endpoint(db,marker['clusterId'])
        with db.transaction():
            local.identity(db,marker['clusterId'])
            row=db.execute("""SELECT a.consumed_at IS NOT NULL AND a.revoked_at IS NULL AND a.policy_digest=%s AND a.binding_digest=%s AND x.policy_digest=%s AND x.binding_digest=%s AND a.tenant_id=x.tenant_id AND a.subject=x.subject AND m.member_role='viewer' AND m.active FROM snapshot_v1.tenant_onboarding_approval a JOIN snapshot_v1.tenant_onboarding_audit x ON x.approval_digest=a.approval_digest JOIN snapshot_v1.membership m ON (m.tenant_id,m.subject)=(a.tenant_id,a.subject) WHERE a.approval_digest=%s AND a.tenant_id=%s AND a.subject=%s""",(policy,binding,policy,binding,approval,tenant,subject)).fetchall()
            need(row==[(True,)])
            need(db.execute('SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id=%s AND subject=%s AND active',(tenant,subject)).fetchone()==(0,))
    print('Owner-local committed viewer verified; actual owner browser login NOT verified')

def main():
    need(len(sys.argv)==2 and sys.argv[1] in ('attest-approve','attest-apply','approve','apply','verify-onboarded'))
    mode=sys.argv[1]; marker,values,details=context()
    if mode=='verify-onboarded':verify_onboarded(marker,values,details)
    elif mode.startswith('attest-'):
        sys.stdout.write(canonical(attest(mode[7:],marker,details)).decode('ascii'))
    else:operate(mode,details,values)

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Owner-local onboarding HOLD; no outcome assumed') from None
