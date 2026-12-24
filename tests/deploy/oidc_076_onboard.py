"""Disposable local 076 onboarding using exact canonical approval/apply authority."""
import json, secrets,os,sys
from pathlib import Path
import psycopg
ROOT=Path('/app')
sys.path.insert(0,str(ROOT/'deploy/smarton'))
from internal.db import owner_local_074 as local
from onboard_customer import request_digests,ROLE
from entry import profile_secret
from psycopg import sql
def run():
    if os.environ.get('SMARTON_076_CI_DISPOSABLE')!='yes':raise ValueError()
    op=Path('/run/local-074-operator');ca='/run/secrets/smarton-db-ca.pem'
    marker=json.loads((op/'cluster.json').read_bytes())
    if marker.get('scope')!='owner-local-disposable' or marker.get('database')!=local.DB or marker.get('host')!=local.HOST or marker.get('admin')!=local.ADMIN or marker.get('manifest')!=local.MANIFEST:raise ValueError()
    def conn(role,pw):
        return psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=role,password=pw,sslmode='verify-full',sslrootcert=ca,connect_timeout=5)
    with conn(local.ADMIN,profile_secret(op/'admin-password',{(0,0,0o400)})) as db:
        local.endpoint(db,marker['clusterId'])
        with db.transaction():local.identity(db,marker['clusterId'])
        plan,pins=local.plan_load(ROOT)
        local.verify(db,plan,pins,marker['clusterId'],marker['ledgerSHA256'])
    policy=Path('/run/oidc076-policy').read_bytes()
    req={'approval_nonce':secrets.token_hex(32),'external_subject':'owner-fixture','tenant':'fixture-tenant-076','subject':'fixture-owner-076','provider_ref':'local076','owner_evidence_sha256':secrets.token_hex(32)}
    values=request_digests(policy,json.dumps(req).encode())
    for mode in ('approve','apply'):
        role=ROLE[mode]
        with conn(role,profile_secret(op/'previous-passwords'/role,{(0,0,0o400)})) as db:
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                got=db.execute("""SELECT current_database(),current_user,session_user,
                 r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication,
                 NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid),
                 nullif(current_setting('smarton.tenant',true),'') IS NULL,
                 nullif(current_setting('smarton.session_digest',true),'') IS NULL,pg_my_temp_schema()=0
                 FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
                if got!=(local.DB,role,role,True,True,True,True,True):raise ValueError()
                db.execute("SET LOCAL statement_timeout='10s'")
                db.execute("SET LOCAL lock_timeout='5s'")
                if mode=='approve':
                    db.execute("""INSERT INTO snapshot_v1.tenant_onboarding_approval
                       (approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at)
                       VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '9 minutes')""",values)
                elif db.execute("SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,%s,%s)",values).fetchone()!=(True,):raise ValueError()
    print('076 exact canonical approval + apply committed (controlled viewer only)')
if __name__=='__main__':
    try:run()
    except Exception:raise SystemExit('076 local fixture onboarding rejected') from None
