"""Disposable hosted integration: fresh canonical 024 then local operator.

No fixture ledger, business records, provider callback, or public deployment.
Credentials are random, written only to disposable private CI directories.
"""
import json, os, secrets, sys, subprocess, tempfile
from pathlib import Path
import psycopg
from psycopg import sql
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'deploy/smarton'))
from roles import CANONICAL, OWNER, RUNTIME
from local_reader_074 import READERS
from internal.db import owner_local_074 as local
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile,_scram
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
from internal.db.role_release_review import ReleaseBlocked
from internal.db.role_release_review import canonical

def exact_cli(plan, passwords, previous_passwords, admin_password, cluster_id, ca, dest):
    # This is an ephemeral hosted runner, not a customer's computer. Refuse
    # preexisting system mounts; use the actual one-shot CLI in a clean env.
    operator=Path('/run/local-074-operator');secret_root=Path('/run/secrets')
    def sudo(*args):return subprocess.run(['sudo','-n',*args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert not os.path.lexists(operator) and not os.path.lexists(secret_root)
    made=[]
    try:
        for p in (operator,secret_root):
            sudo('mkdir','-m','0700',str(p));made.append(p)
        sudo('mkdir','-m','0700',str(operator/'role-passwords'))
        sudo('mkdir','-m','0700',str(operator/'previous-passwords'))
        with tempfile.TemporaryDirectory(dir=dest) as td:
            private=Path(td)
            def put(target,data):
                p=private/'value'
                fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,'wb') as f:f.write(data)
                sudo('install','-o','root','-g','root','-m','0400',str(p),str(target));p.unlink()
            marker={'scope':'owner-local-disposable','database':local.DB,'host':local.HOST,'admin':local.ADMIN,'clusterId':cluster_id,'manifest':local.MANIFEST}
            put(operator/'cluster.json',canonical(marker))
            put(operator/'admin-password',admin_password.encode())
            for role in plan.document['roles']:put(operator/'role-passwords'/role,passwords[role].encode())
            for role,pw in previous_passwords.items():put(operator/'previous-passwords'/role,pw.encode())
            put(secret_root/'smarton-db-ca.pem',ca.read_bytes())
            def cli(mode):
                result=sudo('env','-i','PATH=/usr/bin:/bin',f'PYTHONPATH={ROOT}',
                    'SMARTON_LOCAL_074_ENABLE=1','SMARTON_RUNTIME_PROFILE=local',
                    'SMARTON_PROVIDER_MODE=local_chatgpt','SMARTON_DELIVERY_AUTHORIZED=0',
                    'SMARTON_GA4_ENABLE=0',sys.executable,str(ROOT/'deploy/smarton/local-operator-074.py'),mode)
                return json.loads(result.stdout)
            wrong={**marker,'clusterId':'1000000000000'}
            put(operator/'cluster.json',canonical(wrong))
            try:cli('fresh')
            except subprocess.CalledProcessError:pass
            else:raise AssertionError('wrong local marker accepted')
            put(operator/'cluster.json',canonical(marker))
            fresh=cli('fresh')
            marker['ledgerSHA256']=fresh['priorLedgerSHA256']
            put(operator/'cluster.json',canonical(marker))
            verified=cli('verify')
            assert fresh==verified
            return verified
    finally:
        for p in reversed(made):sudo('rm','-rf','--',str(p))

def run():
    assert os.environ.get('SMARTON_074_CI_DISPOSABLE')=='yes'
    ca=Path(os.environ['LOCAL074_CA']).resolve()
    dest=Path(os.environ['LOCAL074_MOUNTS']).resolve()
    assert ca.is_file() and dest.is_dir() and not list(dest.iterdir())
    admin_password=os.environ['LOCAL074_ADMIN_PASSWORD']
    passwords={r:secrets.token_hex(32) for r in (*CANONICAL,OWNER)}
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    def conn(role):
        return psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=role,
            password=admin_password if role==local.ADMIN else passwords[role],
            sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5)
    with conn(local.ADMIN) as db:
        v,cluster_id,ssl=db.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT system_identifier::text FROM pg_control_system()),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone()
        expect('actual_fresh_pg16_tls',(v,ssl),(16,True))
        expect('database_identity',db.execute('SELECT current_database(),current_user').fetchone(),(local.DB,local.ADMIN))
        expect('empty_canonical_role_inventory',db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(passwords),)).fetchone(),(0,))
        for role,pw in passwords.items():
            db.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(pw))))
        db.execute(sql.SQL('REVOKE CONNECT,CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(local.DB)))
        db.execute(sql.SQL('GRANT CREATE ON DATABASE {} TO {}').format(sql.Identifier(local.DB),sql.Identifier(OWNER)))
        for role in passwords:db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(local.DB),sql.Identifier(role)))
    with conn(OWNER) as db:expect('canonical018',migrate(db,expected_database=local.DB)['applied'][-1],'018_tenant_onboarding')
    p19={r:secrets.token_hex(32) for r in ('profile_reader','profile_writer','profile_approver')}
    with conn(local.ADMIN) as db:expect('canonical019',migrate_profile(db,expected_database=local.DB,expected_admin=local.ADMIN,passwords=p19)['current'],'019_profile')
    passwords.update(p19)
    p20=secrets.token_hex(32)
    with conn(local.ADMIN) as db:expect('canonical020',migrate_ga4_customer(db,expected_database=local.DB,expected_admin=local.ADMIN,password=p20)['current'],'020_ga4_customer')
    passwords['ga4_customer_reader']=p20
    p23={r:secrets.token_hex(32) for r in A13_ROLES}
    with conn(local.ADMIN) as db:migrate_a13(db,expected_database=local.DB,expected_admin=local.ADMIN,passwords=p23)
    passwords.update(p23)
    with conn(local.ADMIN) as db:expect('canonical024',migrate_a13_source(db,expected_database=local.DB,expected_admin=local.ADMIN)['current'],'024_a13_ga4_source_lineage')
    with conn(OWNER) as db:expect('old_exact_before',verify_a13_source(db,expected_database=local.DB)['current'],'024_a13_ga4_source_lineage')
    plan,pins=local.plan_load(ROOT)
    new={r:secrets.token_hex(32) for r in plan.document['roles']}
    expect('no_role_collisions',set(new)&set(passwords),set())
    # Wrong identifier fails before any new DDL.
    try:
        with conn(local.ADMIN) as db:local.apply(db,plan,pins,new,'1000000000000',rollback_only=True)
    except ReleaseBlocked:checks.append('wrong_cluster_denied')
    else:raise AssertionError('wrong_cluster')
    with conn(local.ADMIN) as db:first=local.apply(db,plan,pins,new,cluster_id,rollback_only=True)
    with conn(OWNER) as db:expect('old_exact_after_rollback',verify_a13_source(db,expected_database=local.DB)['current'],'024_a13_ga4_source_lineage')
    verified=exact_cli(plan,new,passwords,admin_password,cluster_id,ca,dest)
    expect('actual_cli_ledger_matches_rehearsal',verified['priorLedgerSHA256'],first['priorLedgerSHA256'])
    expect('exact_069_catalog',verified['catalog'],local.EXPECTED)
    expect('no_production_approval',verified['productionApproved'],False)
    passwords.update(new)
    runtime=set(RUNTIME)|{'profile_reader','ga4_customer_reader','a13_customer_reader'}|set(READERS)
    for role in READERS:
        with conn(role) as db:
            row=db.execute("SELECT current_user,session_user,current_database(),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone()
            expect(role+'_actual_tls',row,(role,role,local.DB,True))
    # Customer directory mounts only reader/runtime passwords; all other
    # proposal operator/writer credentials stay absent from the container.
    rs=dest/'runtime';ss=dest/'secrets';rs.mkdir(mode=0o700);ss.mkdir(mode=0o700)
    def put(d,n,b):
        fd=os.open(d/n,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f:f.write(b)
    for role in RUNTIME:put(rs,role,passwords[role].encode())
    for role,name in {'profile_reader':'smarton-profile-reader-password','ga4_customer_reader':'smarton-ga4-customer-reader-password','a13_customer_reader':'smarton-a13-customer-reader-password'}.items():
        put(ss,name,passwords[role].encode())
    for role in READERS:put(ss,'smarton-local-074-'+role.replace('_','-')+'-password',passwords[role].encode())
    put(ss,'smarton-db-ca.pem',ca.read_bytes())
    # Controlled, intentionally non-routable identity policy: readiness only.
    # Actual owner login is not asserted by this test.
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    issuer='https://identity-owner-local-074.invalid'
    put(ss,'smarton-oidc-policy.json',json.dumps({'issuer':issuer,'authorization_endpoint':issuer+'/authorize','token_endpoint':issuer+'/token','jwks_endpoint':issuer+'/keys','client_id':'local-074','provider_ref':'local074','keys':{'fixture':key},'bindings':{'owner-fixture':{'tenant':'owner-fixture','subject':'owner-fixture'}},'mfa_acr':['mfa']}).encode())
    put(ss,'smarton-oidc-client-secret',secrets.token_hex(32).encode())
    put(ss,'smarton-oidc-cookie-key',secrets.token_bytes(32))
    put(ss,'smarton-session-view-key',secrets.token_bytes(32))
    print(json.dumps({'passed':len(checks),'checks':checks,'externalProviderCalls':0,'actualOwnerLogin':False,'canonicalAdopted':False,'catalog':verified['catalog']}))

if __name__=='__main__':run()
