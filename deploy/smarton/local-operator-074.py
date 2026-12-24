"""One-shot operator for the dedicated empty owner-local database only."""
import json,os,stat,sys
from pathlib import Path
from entry import profile_secret
from internal.db import owner_local_074 as local
from internal.db.role_release_review import canonical,digest

def protected_json(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))!=(0,0,0o400) or not 0<st.st_size<=4096:
            raise ValueError('private local operator marker')
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(4097)
        if len(raw)!=st.st_size:raise ValueError('private local marker changed')
        value=json.loads(raw)
        if canonical(value)!=raw:raise ValueError('local marker must be exact canonical JSON')
        return value
    finally:os.close(fd)

def main():
    import psycopg
    if (os.environ.get('SMARTON_LOCAL_074_ENABLE')!='1' or os.environ.get('SMARTON_RUNTIME_PROFILE')!='local'
        or os.environ.get('SMARTON_PROVIDER_MODE')!='local_chatgpt' or os.environ.get('SMARTON_DELIVERY_AUTHORIZED')!='0'
        or os.environ.get('SMARTON_GA4_ENABLE','0')!='0' or any(k.startswith(('PG','SMARTON_DB_','SMARTON_VAULT')) for k in os.environ)):
        raise ValueError('local-only operator mode')
    if len(sys.argv)!=2 or sys.argv[1] not in ('fresh','verify'):raise ValueError('explicit fresh/verify')
    root=Path(__file__).resolve().parents[2]
    plan,pins=local.plan_load(root)
    path=Path('/run/local-074-operator')
    marker=protected_json(path/'cluster.json')
    if (type(marker)is not dict or set(marker)!=({'scope','database','host','admin','clusterId','manifest','ledgerSHA256'} if sys.argv[1]=='verify' else {'scope','database','host','admin','clusterId','manifest'})
        or (marker.get('scope'),marker.get('database'),marker.get('host'),marker.get('admin'),marker.get('manifest'))!=('owner-local-disposable',local.DB,local.HOST,local.ADMIN,local.MANIFEST)):
        raise ValueError('local marker authority')
    admin=profile_secret(path/'admin-password',{(0,0,0o400)})
    ca=Path('/run/secrets/smarton-db-ca.pem')
    if not ca.is_file() or ca.is_symlink():raise ValueError('private local TLS CA')
    def connect():
        return psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=local.ADMIN,password=admin,
            sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5)
    # Check independently pinned cluster identity BEFORE submitting any
    # other role credential; a TLS-valid same-name DB is not sufficient.
    with connect() as db:
        local.endpoint(db,marker['clusterId'])
        with db.transaction():local.identity(db,marker['clusterId'])
    if sys.argv[1]=='fresh':
        roles=path/'role-passwords'
        if not roles.is_dir() or roles.is_symlink() or {p.name for p in roles.iterdir()}!=set(plan.document['roles']):
            raise ValueError('exact local operator roles')
        passwords={r:profile_secret(roles/r,{(0,0,0o400)}) for r in plan.document['roles']}
        from roles import CANONICAL,OWNER
        from internal.db.a13_migration import ROLES as A13_ROLES
        old_names=set(CANONICAL)|{OWNER,'profile_reader','profile_writer','profile_approver','ga4_customer_reader'}|set(A13_ROLES)
        existing=path/'previous-passwords'
        if not existing.is_dir() or existing.is_symlink() or {p.name for p in existing.iterdir()}!=old_names:
            raise ValueError('exact prior local password inventory')
        old={r:profile_secret(existing/r,{(0,0,0o400)}) for r in old_names}
        all_values=[admin,*old.values(),*passwords.values()]
        if len(set(all_values))!=len(all_values):raise ValueError('local role credential reuse')
        # Prove the prior inventory matches actual existing credentials, not a
        # fabricated password list. Connections are to the same private DB.
        for role,pw in old.items():
            with psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=role,password=pw,
                sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5) as db:
                if db.execute('SELECT current_user,session_user,current_database(),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())').fetchone()!=(role,role,local.DB,True):
                    raise ValueError('prior local role credential invalid')
        with connect() as db: first=local.apply(db,plan,pins,passwords,marker['clusterId'],rollback_only=True)
        with connect() as db: second=local.apply(db,plan,pins,passwords,marker['clusterId'],rollback_only=True,prior_ledger_sha=first['priorLedgerSHA256'])
        if first!=second:raise ValueError('local rehearsal mismatch')
        with connect() as db: final=local.apply(db,plan,pins,passwords,marker['clusterId'],rollback_only=False,prior_ledger_sha=first['priorLedgerSHA256'])
        with connect() as db: verified=local.verify(db,plan,pins,marker['clusterId'],final['priorLedgerSHA256'])
    else:
        with connect() as db: verified=local.verify(db,plan,pins,marker['clusterId'],marker['ledgerSHA256'])
    print(json.dumps(verified,sort_keys=True))

if __name__=='__main__':
    try:main()
    except Exception:
        print('SMARTon private local operator rejected',file=sys.stderr);sys.exit(1)
