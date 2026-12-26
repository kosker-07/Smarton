"""Actual isolated immutable PostgreSQL16 TLS issuer serialization regression.

Only fresh built-in postgres account, random local secret, private loopback,
no business schema/role/customer/provider. Exact strict expected issuer string.
"""
import hashlib,json,os,re,secrets,stat,subprocess,tempfile,time,unittest
from pathlib import Path
from internal.runtime.current115_product_test_business_roles import _role_session_match
ROOT=Path(__file__).resolve().parents[2]
SUP="tests/deploy/current115_product_test_business_scratch_supervisor.py"
OLD="a07c2d1c0f1ae9e6d8ce8df08d3c6377706d1f29"
OLD_EXPECTED="CN=product-test-business-client-ca"
EXPECTED="/CN=product-test-business-client-ca"
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
LABEL="smarton.scratch.issuer-dn-compat"
def run(*args,timeout=30):
    p=subprocess.run(args,capture_output=True,timeout=timeout)
    if p.returncode!=0:
        stage=args[1] if args[0]=="docker" and len(args)>1 and args[1] in ("create","start","inspect","exec","rm") else "local"
        lower=p.stderr.lower();category="image_missing" if b"no such image" in lower else "mount_invalid" if b"mount" in lower else "runtime_unavailable" if b"cannot connect to the docker daemon" in lower else "other"
        raise RuntimeError("fixed isolated tool refused "+stage+" "+category)
    return p.stdout
def certs(directory):
    def ca(name,cn):
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+cn,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(directory/(name+".key")),"-out",str(directory/(name+".pem")))
    ca("server-ca","product-test-business-server-ca");ca("client-ca","product-test-business-client-ca")
    for name,cn,issuer,ext in (("server","localhost","server-ca","serverAuth\nsubjectAltName=DNS:localhost"),("client","postgres","client-ca","clientAuth")):
        run("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+cn,"-keyout",str(directory/(name+".key")),"-out",str(directory/(name+".csr")))
        path=directory/(name+".ext");path.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+ext+"\n")
        run("openssl","x509","-req","-days","1","-in",str(directory/(name+".csr")),"-CA",str(directory/(issuer+".pem")),"-CAkey",str(directory/(issuer+".key")),"-CAcreateserial","-extfile",str(path),"-out",str(directory/(name+".pem")))
class Cases(unittest.TestCase):
    def test_exact_single_fixture_literal_and_strict_comparison(self):
        old=run("git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show",OLD+":"+SUP).decode()
        self.assertEqual(old.count('client_issuer_dn="'+OLD_EXPECTED+'"'),1)
        self.assertEqual((ROOT/SUP).read_text(),old.replace('client_issuer_dn="'+OLD_EXPECTED+'"','client_issuer_dn="'+EXPECTED+'"'))
        sample=("127.0.0.1",True,EXPECTED,1);self.assertEqual(_role_session_match(sample,("127.0.0.1",True,OLD_EXPECTED,1)),{"server":True,"ssl":True,"issuer":False,"serial":True})
        self.assertNotEqual(sample,("127.0.0.1",True,OLD_EXPECTED,1));self.assertNotEqual(sample,("127.0.0.1",True,"/CN=unrelated",1))
    def test_actual_pinned_pg_tls_exact_issuer(self):
        self.assertEqual(os.geteuid(),0)
        token=secrets.token_hex(8);name="smarton-issuer-dn-"+token
        with tempfile.TemporaryDirectory(prefix=name+"-") as d:
            root=Path(d);root.chmod(0o755);private=root/"private";private.mkdir(mode=0o700)
            certs(private)
            mounted=root/"mounted";mounted.mkdir(mode=0o755)
            for file in ("server-ca.pem","client-ca.pem","server.pem","server.key","client.pem","client.key"):
                path=mounted/file;path.write_bytes((private/file).read_bytes())
                if file.endswith(".key"):os.chown(path,70,70);path.chmod(0o400)
                else:path.chmod(0o444)
            password=secrets.token_hex(32)
            secret=mounted/"password";secret.write_text(password+"\n");os.chown(secret,70,70);secret.chmod(0o400)
            pgpass=mounted/"pgpass";pgpass.write_text("localhost:5432:postgres:postgres:"+password+"\n");os.chown(pgpass,70,70);pgpass.chmod(0o400)
            hba=mounted/"pg_hba.conf";hba.write_text("local all all trust\nhostssl postgres postgres 127.0.0.1/32 scram-sha-256 clientcert=verify-full\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n");hba.chmod(0o444)
            # New unique fixture label; no removal if unexpected ownership.
            absent=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5)
            self.assertNotEqual(absent.returncode,0);self.assertIn(b"No such",absent.stderr)
            try:
                ident=run("docker","create","--pull=never","--name",name,"--label",LABEL+"="+token,"--network","none","--mount","type=bind,source="+str(mounted)+",target=/tls,readonly","-e","POSTGRES_PASSWORD_FILE=/tls/password",PG,"-c","listen_addresses=127.0.0.1","-c","ssl=on","-c","ssl_cert_file=/tls/server.pem","-c","ssl_key_file=/tls/server.key","-c","ssl_ca_file=/tls/client-ca.pem","-c","hba_file=/tls/pg_hba.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none").decode().strip()
                self.assertRegex(ident,r"^[a-f0-9]{64}$")
                meta=json.loads(run("docker","inspect",ident))[0];self.assertEqual(meta["Config"]["Labels"][LABEL],token);self.assertEqual(meta["HostConfig"]["NetworkMode"],"none");self.assertFalse(meta["HostConfig"]["PortBindings"])
                run("docker","start",ident)
                for _ in range(80):
                    q=subprocess.run(["docker","exec","-u","postgres",ident,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -h 127.0.0.1 -p 5432'],capture_output=True,timeout=3)
                    if q.returncode==0:break
                    time.sleep(.25)
                else:self.fail("fixed isolated PG readiness")
                dsn="host=localhost hostaddr=127.0.0.1 dbname=postgres user=postgres sslmode=verify-full sslrootcert=/tls/server-ca.pem sslcert=/tls/client.pem sslkey=/tls/client.key passfile=/tls/pgpass connect_timeout=3"
                sql="BEGIN READ ONLY; SELECT json_build_array(host(inet_server_addr()),s.ssl,s.issuer_dn,s.client_serial::text) FROM pg_stat_ssl s WHERE pid=pg_backend_pid(); ROLLBACK"
                row=json.loads(run("docker","exec","-u","postgres",ident,"psql","-XAtqw","-v","ON_ERROR_STOP=1",dsn,"-c",sql))
                from cryptography import x509
                serial=x509.load_pem_x509_certificate((mounted/"client.pem").read_bytes()).serial_number
                actual=(row[0],row[1],row[2],int(row[3]))
                self.assertTrue(actual==("127.0.0.1",True,EXPECTED,serial))
                self.assertTrue(actual!=("127.0.0.1",True,OLD_EXPECTED,serial));self.assertTrue(actual!=("127.0.0.1",True,"/CN=unrelated",serial))
                self.assertEqual(_role_session_match(actual,("127.0.0.1",True,EXPECTED,serial)),{"server":True,"ssl":True,"issuer":True,"serial":True})
                print("ISOLATED_PG16_TEST_TLS_ISSUER_EXACT_ONLY_TRUE_AND_OLD_FALSE",flush=True)
            finally:
                found=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5)
                if found.returncode==0:
                    meta=json.loads(found.stdout)[0];self.assertEqual(meta["Config"]["Labels"][LABEL],token)
                    run("docker","rm","-f","-v",meta["Id"])
                else:self.assertIn(b"No such",found.stderr)
                absent=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5);self.assertNotEqual(absent.returncode,0);self.assertIn(b"No such",absent.stderr)
                print("ISOLATED_PG16_ISSUER_TEST_OWNED_CLEANUP_TRUE",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
