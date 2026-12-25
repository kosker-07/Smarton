"""Hosted disposable PG16 authentication-only; no receipt or send authority."""
import os,sys,subprocess,json
from contextlib import closing
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from internal.runtime import provider_openai_a01_signed_mtls_receipt_reviewer as p
from internal.runtime import provider_openai_a01_receipt_reviewer_process as old

def test():
    assert os.getuid()==os.geteuid()==p.REVIEWER_UID and os.getgid()==p.REVIEWER_UID and not os.getgroups()
    assert not any(k.startswith(('PG','OPENAI_','PYTHON')) for k in os.environ)
    cert=x509.load_pem_x509_certificate((p.ROOT/p.CERT).read_bytes())
    digest=sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    cfg,actual=p.database_config(p.REVIEWER_UID,digest)
    checks=set()
    def ok(name,cond):
        assert cond and name not in checks,name
        checks.add(name)
    def deny(name,fn):
        try:
            v=fn()
            if hasattr(v,'close'):v.close()
        except Exception:ok(name,True)
        else:raise AssertionError(name)
    ok('legacy_exact_endpoint_unchanged',old.DATABASE=='smarton_w07_service' and old.ROOT.as_posix()=='/run/secrets')
    ok('native_distinct_process_uid',os.geteuid()==61241)
    with closing(p.native_connection(cfg,actual)) as db:
        ok('actual_client_cert_serial_and_role',db.execute('SELECT current_user,current_database()').fetchone()==(p.ROLE,p.DATABASE))
    deny('wrong_certificate_fingerprint',lambda:p.database_config(p.REVIEWER_UID,'0'*64))
    deny('wrong_private_uid',lambda:p.database_config(42042,digest))
    deny('wrong_password',lambda:p.native_connection({**cfg,'password':'0'*64},actual))
    # Supplying no certificate fails HBA; empty explicit paths preclude fallback.
    deny('missing_native_certificate',lambda:p.native_connection({**cfg,'sslcert':'/nonexistent/smarton.crt','sslkey':'/nonexistent/smarton.key'},actual))
    deny('wrong_client_serial',lambda:p.native_connection(cfg,x509.load_pem_x509_certificate((p.ROOT/p.CA).read_bytes())))
    deny('cross_role_login',lambda:p.native_connection({**cfg,'user':'role_attempt_runtime'},actual))
    deny('old_endpoint_dsn',lambda:p.mtls_dsn((p.ROOT/p.DSN).read_bytes().replace(b'port=5432',b'port=55432')))
    deny('missing_mtls_dsn',lambda:p.mtls_dsn((p.ROOT/p.DSN).read_bytes().replace(b'sslkey=',b'badkey=')))
    # Actual executable defaults OFF and wrong/absent root descriptor stays HOLD.
    argv=[sys.executable,'-B','-m',p.__name__]
    for name,env in [('default_off',{'PATH':'/usr/bin:/bin'}),('ambient_pg',{'PATH':'/usr/bin:/bin','SMARTON_MANAGED_RECEIPT_REVIEW':p.ENABLE,'PGUSER':p.ROLE}),('no_private_fd',{'PATH':'/usr/bin:/bin','SMARTON_MANAGED_RECEIPT_REVIEW':p.ENABLE})]:
        result=subprocess.run(argv,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        status=json.loads(result.stdout)
        ok('actual_entry_'+name,result.returncode==78 and status['status']=='HOLD' and status['stage']==('review' if name=='no_private_fd' else 'identity') and result.stderr==b'')
    print(json.dumps({'passed':len(checks),'checks':sorted(checks),'actual_receipt':False,'provider_calls':0,'production':False},sort_keys=True),flush=True)

if __name__=='__main__':test()
