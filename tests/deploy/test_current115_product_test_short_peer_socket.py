"""Actual PG16 root peer proof on original overlength vs contained short socket.
No canonical schema, business roles, customer, provider, port or transport.
The one standalone server exposes only two private Unix socket binds so the
same loaded original HBA/ident policy is tested against both host path lengths.
"""
import json,os,secrets,stat,subprocess,tempfile,time,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from types import MethodType,SimpleNamespace
from unittest.mock import patch
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID
from tests.deploy import current115_product_test_continued_phase_host as phase
from tests.deploy import current115_product_test_continued_host as host
from tests.deploy import current115_product_test_continued_runtime_profile as p
from tests.deploy.current115_product_test_short_socket_path import short_socket_path,endpoint_bytes,UNIX_PATH_MAX,SOCKET_FILENAME
from tests.deploy.current115_product_test_native_scratch import inspect_resource,remove_labeled,no_ports
from test_current115_product_test_continued_phase_host import Cases as Fixture,projection,PG
LABEL="smarton.scratch.short-peer-socket-regression"
def cmd(*args,timeout=20):
    q=subprocess.run(args,capture_output=True,timeout=timeout)
    if q.returncode!=0:raise RuntimeError("isolated short peer fixture HOLD")
    return q.stdout
def _category(exc):
    # Never print exception text or socket path; compare only fixed libpq
    # refusal categories for this exact isolated connection.
    msg=str(exc).lower()
    if "unix-domain socket path" in msg and "too long" in msg:return "path_too_long"
    if "peer authentication failed" in msg:return "peer_denied"
    if "no such file or directory" in msg:return "socket_absent"
    return "other"
def probe(path):
    try:
        with psycopg.connect(host=str(path),port=5432,dbname="smarton",user="smarton_admin",connect_timeout=2) as c:
            row=c.execute("SELECT current_user,session_user,current_database(),inet_client_addr() IS NULL").fetchone()
            return "exact_root_peer" if row==("smarton_admin","smarton_admin","smarton",True) else "context_mismatch"
    except psycopg.Error as exc:return _category(exc)
class Cases(unittest.TestCase):
    def test_fixed_contained_endpoint_boundary_and_alias_denial(self):
        self.assertEqual(UNIX_PATH_MAX,107)
        with tempfile.TemporaryDirectory(prefix="smarton-prospective115-"+secrets.token_hex(6)+"-",dir="/tmp") as td:
            root=Path(td);w=root/("smarton-product-business-"+secrets.token_hex(6));w.mkdir(mode=0o700)
            self.assertEqual(endpoint_bytes(w/"socket-parent"/"socket"),122)
            self.assertEqual(endpoint_bytes(short_socket_path(w)),105)
            self.assertEqual(short_socket_path(w),w/"p"/"s")
            longer=root/"very-long";longer.mkdir();other=longer/w.name;other.mkdir()
            with self.assertRaises(ValueError):short_socket_path(other)
            (w/"p").symlink_to(root)
            with self.assertRaises(ValueError):short_socket_path(w)
            (w/"p").unlink()
    def test_actual_pg_root_peer_old_overlength_new_short_same_mapping(self):
        self.assertTrue(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_SHORT_PEER_SOCKET_DISPOSABLE_ONLY")=="yes")
        Fixture.setUpClass();f=Fixture;token=secrets.token_hex(6);name="smarton-product-business-"+token+"-runtime"
        with tempfile.TemporaryDirectory(prefix="smarton-prospective115-"+secrets.token_hex(6)+"-",dir="/tmp") as td:
            root=Path(td);work=root/("smarton-product-business-"+token);work.mkdir(mode=0o700)
            old=work/"socket-parent"/"socket";short=short_socket_path(work)
            for path in (old,short):
                path.parent.mkdir(mode=0o700);path.mkdir(mode=0o700);os.chown(path,70,70)
            self.assertEqual((endpoint_bytes(old),endpoint_bytes(short)),(122,105))
            config=work/"config";config.mkdir(mode=0o755)
            ca=x509.load_pem_x509_certificate(f.server);key=rsa.generate_private_key(public_exponent=65537,key_size=2048);at=datetime.now(timezone.utc)
            cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])).issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=3)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False).sign(f.serverkey,hashes.SHA256())
            old_hba,_=p._render_hba("10.234.23.3","10.234.23.5","10.234.23.6",p.INITIAL);initial=projection(p.INITIAL,old_hba,f.customer,f.cc)
            bootstrap_hba=b"local all smarton_admin peer map=product_test_business_local\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
            payload={"server.pem":cert.public_bytes(Encoding.PEM),"server.key":key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()),"client-ca.pem":f.customer,"client-crl.pem":f.cc,"pg_hba.conf":bootstrap_hba,"pg_ident.conf":phase.INITIAL_IDENT,"password":secrets.token_hex(32).encode()}
            for file,raw in payload.items():
                a=config/file;a.write_bytes(raw);os.chown(a,70,70);a.chmod(0o400)
            script="""set -eu
r=/run/smarton-product-test-business-volatile/private
install -d -o postgres -g postgres -m0700 "$r"
for f in server.pem server.key client-ca.pem client-crl.pem pg_hba.conf pg_ident.conf; do install -o postgres -g postgres -m0400 "/config/$f" "$r/$f";done
exec docker-entrypoint.sh postgres -c listen_addresses='' -c unix_socket_directories=/var/run/postgresql,/var/run/postgresql-legacy -c ssl=on -c ssl_cert_file="$r/server.pem" -c ssl_key_file="$r/server.key" -c ssl_ca_file="$r/client-ca.pem" -c ssl_crl_file="$r/client-crl.pem" -c hba_file="$r/pg_hba.conf" -c ident_file="$r/pg_ident.conf" -c log_statement=none
"""
            self.assertIsNone(inspect_resource("container",name));created=False
            try:
                ident=cmd("docker","create","--pull=never","--name",name,"--label",LABEL+"="+token,"--network","none","--tmpfs","/run/smarton-product-test-business-volatile:rw,noexec,nosuid,nodev,mode=0710,uid=0,gid=70","--mount","type=bind,source="+str(config)+",target=/config,readonly","--mount","type=bind,source="+str(short)+",target=/var/run/postgresql","--mount","type=bind,source="+str(old)+",target=/var/run/postgresql-legacy","-e","POSTGRES_USER=smarton_admin","-e","POSTGRES_DB=smarton","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/config/password","--entrypoint","sh",PG,"-ec",script).decode().strip();created=True
                meta=inspect_resource("container",name);self.assertEqual(meta["Id"],ident);self.assertEqual(meta["Config"]["Labels"][LABEL],token);self.assertEqual(meta["HostConfig"]["NetworkMode"],"none");no_ports(meta)
                cmd("docker","start",ident)
                for _ in range(80):
                    q=subprocess.run(["docker","exec","-u","postgres",ident,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && test "$(psql -XAtw -U smarton_admin -d smarton -qc "SELECT 1")" = 1'],capture_output=True,timeout=3)
                    if q.returncode==0:break
                    time.sleep(.25)
                else:self.fail("isolated peer PG readiness HOLD")
                for path in (old,short):
                    path.chmod(0o700);d=path.lstat();a=path.parent.lstat();self.assertEqual((d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode)),(70,70,0o700));self.assertEqual((a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode)),(0,0,0o700));self.assertTrue(stat.S_ISSOCK((path/SOCKET_FILENAME).lstat().st_mode))
                with patch.object(phase,"gate"):
                    phase._publish_parts(ident,phase._projection_parts(initial));phase._reload(name,ident,phase._projection_parts(initial))
                self.assertEqual(phase._read_config(ident),phase._projection_parts(initial))
                self.assertEqual(probe(short),"peer_denied")
                self.assertEqual(probe(old),"path_too_long")
                live=SimpleNamespace(_target=lambda:ident,_peer="initial",_l=SimpleNamespace(runtime_name=name),socket_dir=short)
                live._peer_read=MethodType(host.ProductTestContinuedHost._peer_read,live);live._peer_check=MethodType(host.ProductTestContinuedHost._peer_check,live)
                base=(old_hba,phase.INITIAL_IDENT);approved=(old_hba,host.ROOT_MAP)
                self.assertEqual(live._peer_read(),base)
                host.ProductTestContinuedHost._peer_write(live,base,approved,"smarton_admin");live._peer="smarton_admin"
                self.assertEqual(live._peer_read(),approved);self.assertEqual(probe(short),"exact_root_peer");self.assertEqual(probe(old),"path_too_long")
                # Same loaded exact policy works from the container's short
                # legacy bind path, proving its host-only length refusal.
                q=phase._docker_exec(ident,"0","psql","-XAtw","-h","/var/run/postgresql-legacy","-U","smarton_admin","-d","smarton","-qc","SELECT (current_user='smarton_admin' AND session_user='smarton_admin' AND current_database()='smarton' AND inet_client_addr() IS NULL)::text").strip()
                self.assertEqual(q,b"true")
                print(json.dumps({"actual_peer_socket_length_regression":True,"old_endpoint_bytes":endpoint_bytes(old),"new_endpoint_bytes":endpoint_bytes(short),"old_after_approved_mapping":"path_too_long","new_before_mapping":"peer_denied","new_after_mapping":"exact_root_peer","same_loaded_legacy_container_peer":True},sort_keys=True),flush=True)
                host.ProductTestContinuedHost._peer_write(live,approved,base,"initial");live._peer="initial"
                self.assertEqual(live._peer_read(),base);self.assertEqual(probe(short),"peer_denied")
                self.assertEqual(phase.read_only(name,"SELECT (to_regnamespace('snapshot_v1') IS NULL)::text"),"true")
                self.assertEqual(phase.read_only(name,"SELECT (count(*)=0)::text FROM pg_roles WHERE rolname IN ("+",".join("'"+x+"'" for x in sorted(set(p.START_ROLES)|set(p.A01_ROLES)|set(p.CUSTOMER_ROLES)))+")"),"true")
                print("ACTUAL_SHORT_PEER_SOCKET_EXACT_RELOAD_RESTORE_ZERO_BUSINESS",flush=True)
            finally:
                if created:remove_labeled(cmd,"container",name,LABEL,token)
                self.assertIsNone(inspect_resource("container",name))
                print("ACTUAL_SHORT_PEER_SOCKET_OWNED_CLEANUP",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
