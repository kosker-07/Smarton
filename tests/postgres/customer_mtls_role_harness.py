"""Disposable real PG16 mTLS role proof; no customer or provider access."""
import os, pathlib
from types import SimpleNamespace
from cryptography import x509
import psycopg
from internal.runtime.railway_mtls_customer import verified_mtls_factory

def main():
    if os.environ.get("SMARTON_CUSTOMER_MTLS_DISPOSABLE_ONLY")!="1":
        raise RuntimeError("disposable fixture only")
    root=pathlib.Path(os.environ["SMARTON_CUSTOMER_MTLS_FIXTURE"]).resolve()
    roles=("customer_a","customer_b")
    config=SimpleNamespace(database="smarton_fixture",connections={r:{} for r in roles})
    def params(c,role):
        crt=root/(role+".crt")
        p={"host":"127.0.0.1","port":55432,"dbname":c.database,"user":role,
           "sslmode":"verify-full","sslrootcert":str(root/"ca.crt"),"sslcert":str(crt),
           "sslkey":str(root/(role+".key")),"connect_timeout":5}
        return p,x509.load_pem_x509_certificate(crt.read_bytes()).serial_number
    f=verified_mtls_factory(config,params,psycopg.connect)
    for r in roles:
        db=f(r)()
        try:
            row=db.execute("select current_database(), current_user, session_user, (select ssl from pg_stat_ssl where pid=pg_backend_pid()), current_setting('server_version_num')::int").fetchone()
            assert row[:4]==("smarton_fixture",r,r,True) and 160000<=row[4]<170000,row
        finally:db.close()
    def reject(fn,label):
        try:fn()
        except Exception:print(label+" denied")
        else:raise AssertionError(label+" accepted")
    def wrong_serial(c,r):
        p,s=params(c,r);return p,s+1
    reject(lambda:verified_mtls_factory(config,wrong_serial,psycopg.connect),"wrong certificate serial")
    def wrong_cert(c,r):
        p,s=params(c,r);other=roles[1] if r==roles[0] else roles[0]
        p["sslcert"]=str(root/(other+".crt"));p["sslkey"]=str(root/(other+".key"))
        return p,s
    reject(lambda:verified_mtls_factory(config,wrong_cert,psycopg.connect),"wrong role certificate")
    def no_tls(c,r):
        p,s=params(c,r);p["sslmode"]="disable";return p,s
    reject(lambda:verified_mtls_factory(config,no_tls,psycopg.connect),"plaintext connection")
    reject(lambda:f("unknown"),"unconfigured identity")
    print("REAL_PG16_MTLS_PROOF PASS 6/6; no provider, no customer data")
if __name__=="__main__":main()
