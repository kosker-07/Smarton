"""Hosted isolated native PG16 identity-only smoke for the review profile.
Does not create a product manifest, grant, attempt, dispatch or customer record.
"""
import os
from contextlib import closing
from pathlib import Path
from cryptography import x509
from psycopg.conninfo import make_conninfo
import psycopg
from internal.runtime import provider_openai_broker_signed_mtls_review as signed

def main():
    if (os.getenv('GITHUB_ACTIONS'),os.getenv('GITHUB_REPOSITORY'),os.getenv('SMARTON_SIGNED_A01_MTLS_AUTH_ONLY'))!=('true','kosker-07/Smarton','yes'):
        raise SystemExit('disposable hosted identity-only fixture')
    checks=[]
    def check(label,value):
        assert value is True and label not in checks,label
        checks.append(label)
    for role in signed.ROLES:
        cfg=signed.mtls_dsn((signed.ROOT/signed.FILES[role]).read_bytes(),role)
        cert=x509.load_pem_x509_certificate((signed.ROOT/signed.CERTS[role]).read_bytes())
        with closing(signed.native_mtls_connection(cfg,cert,role)) as db:
            check(role+'_exact_pg16',db.info.server_version//10000==16)
            with db.transaction():
                check(role+'_exact_native_login',db.execute('SELECT current_user,current_database()').fetchone()==(role,signed.DB))
        wrong=dict(cfg);wrong.pop('sslcert');wrong.pop('sslkey')
        try:
            with closing(psycopg.connect(**wrong)):pass
        except psycopg.OperationalError:check(role+'_password_without_client_certificate_denied',True)
        else:raise AssertionError('password-only login accepted')
        other=next(r for r in signed.ROLES if r!=role)
        wrong=dict(cfg,sslcert=str(signed.ROOT/signed.CERTS[other]),sslkey=str(signed.ROOT/signed.KEYS[other]))
        try:
            with closing(psycopg.connect(**wrong)):pass
        except psycopg.OperationalError:check(role+'_cross_role_certificate_denied',True)
        else:raise AssertionError('cross-role client certificate accepted')
    print({'native_pg16_identity_only':True,'passed':len(checks),'checks':checks,'actual_signed_product_chain':False,'provider_calls':0},flush=True)
if __name__=='__main__':main()
