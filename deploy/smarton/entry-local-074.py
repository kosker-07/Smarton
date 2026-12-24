"""Explicit disposable owner-only local entry; never the production launcher."""
import os
import sys
from pathlib import Path
import entry
from local_reader_074 import LOCAL_DB, LOCAL_HOST, LOCAL_ADMIN, READERS, customer_reader_passwords

def main():
    e=os.environ
    if (e.get('SMARTON_LOCAL_074_ENABLE')!='1' or e.get('SMARTON_RUNTIME_PROFILE')!='local'
        or e.get('SMARTON_PROVIDER_MODE')!='local_chatgpt' or e.get('SMARTON_DELIVERY_AUTHORIZED')!='0'
        or e.get('SMARTON_GA4_ENABLE','0')!='0'
        or any(k.startswith(('PG','SMARTON_DB_','SMARTON_VAULT')) for k in e)):
        raise ValueError('local-only configuration required')
    entry.DB,entry.HOST,entry.ADMIN=LOCAL_DB,LOCAL_HOST,LOCAL_ADMIN
    # This entry has reader-only authority. Precursor and proposal DDL use
    # a separately scoped local operator with independent cluster identity.
    if len(sys.argv)!=2 or sys.argv[1]!='customer':raise ValueError('local customer-only command')
    if os.path.lexists('/run/local-074-operator'):raise ValueError('operator mount forbidden')
    secrets=Path('/run/secrets')
    names={'smarton-db-ca.pem','smarton-oidc-policy.json','smarton-oidc-client-secret',
        'smarton-oidc-cookie-key','smarton-session-view-key','smarton-profile-reader-password',
        'smarton-ga4-customer-reader-password','smarton-a13-customer-reader-password'}
    route=e.get('SMARTON_PRIVATE_IDP_ROUTE_ENABLE','0')
    if route not in ('0','1'):raise ValueError('private identity route flag')
    if route=='1':
        names.add('smarton-private-idp-ca.pem')
    names.update('smarton-local-074-'+r.replace('_','-')+'-password' for r in READERS)
    if {p.name for p in secrets.iterdir()}!=names or any(p.is_symlink() or not p.is_file() for p in secrets.iterdir()):
        raise ValueError('exact local customer secret inventory')
    role_root=Path('/run/role-passwords')
    if {p.name for p in role_root.iterdir()}!=set(entry.RUNTIME):raise ValueError('exact local runtime role inventory')
    for role in entry.RUNTIME:entry.profile_secret(role_root/role,{(0,65534,0o440)})
    entry.customer(local_reader_loader=customer_reader_passwords)


if __name__=='__main__':
    try: main()
    except Exception as exc:
        # Report a bounded exception class, never the exception message,
        # stack trace, passwords, DSN or environment.
        print('SMARTon private local entry rejected ('+type(exc).__name__+')',file=sys.stderr)
        sys.exit(1)
