"""Actual nonbusiness loopback PG16 configuration write/reload/rollback.
No product/customer roles, no provider, no canonical schema or source activation.
"""
import json,os,re,secrets,subprocess,tempfile,time,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa,ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
from cryptography.x509.oid import NameOID
from internal.runtime.current115_product_test_native_identity import canonical,digest
from internal.runtime.current115_product_test_canonical_binding import parse_binding
from tests.deploy import current115_product_test_continued_phase_host as h
from tests.deploy import current115_product_test_continued_runtime_profile as p
from tests.deploy import current115_product_test_continued_host as actual_host
import psycopg
from test_current115_product_test_canonical_customer_source import fixture
from test_current115_product_test_continued_runtime_profile import make_ca
ROOT=Path(__file__).resolve().parents[2]
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
LABEL="smarton.scratch.phase-host-local"
def cmd(*args,timeout=20):
    q=subprocess.run(args,capture_output=True,timeout=timeout)
    if q.returncode!=0:raise RuntimeError("isolated phase tool refused")
    return q.stdout
def projection(phase,hba,ca,crl,roles=frozenset()):
    return p.PhaseProjection(phase,hba,ca,crl,digest(hba),digest(ca),digest(crl),roles)
class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now=int(time.time());v,_,_,native,identity=fixture();token="a"*12;cls.token=token;cls.auth="independent-phase-root-operator"
        cls.scratch=dict(source_container_id="1"*64,source_volume="old",source_image_id="sha256:"+"2"*64,source_archive_sha=v["source_archive_sha"],target_container_id="3"*64,target_volume="new",target_image_id="sha256:"+"4"*64,network_id="5"*64,network_name="isolated",private_cidr=v["business_cidr"],db_ip=v["business_db_ip"],customer_business_ip=v["customer_business_ip"],reviewer_business_ip="10.234.23.4",cluster_identifier=native.cluster,journal_sha=native.journal_sha,plan_sha=v["profile_plan_sha"],approval_mount_sha=native.digest)
        sha=digest(canonical(cls.scratch)[:-1]);v.update(scratch_identity_commitment_sha=sha,product_environment_sha=sha);raw=canonical(v)
        cls.binding=parse_binding(raw,expected_sha=digest(raw),native=native,identity=identity,expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=sha,now=cls.now)
        cls.server,_,cls.serverkey=make_ca(p.SERVER_CN,cls.now);cls.customer,cls.cc,_=make_ca(p.CUSTOMER_CN,cls.now);cls.start,cls.sc,_=make_ca(p.START_CN,cls.now);cls.a01,cls.ac,_=make_ca(p.A01_CN,cls.now)
        cls.client_policy=dict(start_client_ip="10.234.23.5",a01_client_ip="10.234.23.6",server_ca_sha=digest(cls.server),start_client_ca_sha=digest(cls.start),a01_client_ca_sha=digest(cls.a01))
        cls.key=ed25519.Ed25519PrivateKey.generate();cls.public=cls.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        cls.baseline=[[name,name==h.EXISTING_BROWSER,name!=h.EXISTING_BROWSER,name==h.EXISTING_BROWSER,False,False,False,False,False,False,0,0] for name in sorted(set(p.START_ROLES)|set(p.A01_ROLES))]
        peers={}
        for i,(k,suffix,ip) in enumerate((("customer","customer",v["customer_business_ip"]),("start","start-client","10.234.23.5"),("a01","a01-client","10.234.23.6")),6):peers[k]=dict(name="smarton-product-business-"+token+"-"+suffix,container_id=str(i)*64,image_id="sha256:"+str(i)*64,ip=ip)
        for k in ("start","a01"):peers[k]["projection_sha"]="e"*64
        cls.record=dict(purpose=h.PURPOSE,binding_sha=cls.binding.digest,scratch_sha=sha,owner_permission_sha="b"*64,independent_authorizer_actor=cls.auth,public_sha=digest(cls.public),expires_at=cls.now+60,scratch_token=token,runtime_id=cls.scratch["target_container_id"],runtime_image=cls.scratch["target_image_id"],network_id=cls.scratch["network_id"],network_name=cls.scratch["network_name"],source_archive_sha=cls.scratch["source_archive_sha"],peers=peers,socket_mount=dict(path="/tmp/smarton-product-business-"+token+"/p/s",device=1,inode=2,parent_device=1,parent_inode=3,initial_ident_sha=digest(h.INITIAL_IDENT)),initial_hashes={k:"c"*64 for k in h.FILES},role_baseline_sha=digest(canonical(cls.baseline)),catalogue_sha="f"*64,lock_dev=1,lock_ino=2,start_client_ca_sha=cls.client_policy["start_client_ca_sha"],a01_client_ca_sha=cls.client_policy["a01_client_ca_sha"],server_ca_sha=cls.client_policy["server_ca_sha"],phase_config_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def verify(self,v,**changes):
        raw=canonical(v);args=dict(raw=raw,expected_sha=digest(raw),signature=self.key.sign(h.DOMAIN+raw),public=self.public,expected_public_sha=digest(self.public),binding=self.binding,scratch=self.scratch,expected_permission_sha="b"*64,expected_authorizer=self.auth,client_policy=self.client_policy,now=self.now);return h.verify_host_approval(**(args|changes))
    def test_signed_host_scope_and_separate_peer_identity(self):
        good=self.verify(self.record);self.assertEqual(good.record(),self.record)
        for v in (self.record|{"runtime_id":"9"*64},self.record|{"provider_authorized":True},self.record|{"owner_permission_sha":"d"*64},self.record|{"lock_ino":0},self.record|{"peers":self.record["peers"]|{"start":self.record["peers"]["start"]|{"ip":"10.234.23.6"}}}):
            with self.assertRaises(Exception):self.verify(v)
        with self.assertRaises(Exception):self.verify(self.record,signature=b"x"*64)
        with self.assertRaises(Exception):self.verify(self.record,now=self.now+61)
        self.assertEqual(self.verify(self.record,now=self.now+61,retirement=True).record(),self.record)
        self.assertEqual(h.REVIEWED_PHASE_HOST_PINS,())
        with self.assertRaises(Exception):h.gate()
    def test_actual_root_lock_is_signed_inode_and_exclusive(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"phase.lock";path.write_bytes(("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+self.binding.digest+"\n"+self.token+"\n").encode("ascii"));path.chmod(0o400)
            a=path.stat();approval=self.verify(self.record|{"lock_dev":a.st_dev,"lock_ino":a.st_ino})
            first=os.open(path,os.O_RDONLY);second=os.open(path,os.O_RDONLY)
            try:
                h._lock(first,self.binding,approval)
                with self.assertRaises(Exception):h._lock(second,self.binding,approval)
            finally:
                os.close(first);os.close(second)
            fd=os.open(path,os.O_RDONLY)
            try:h._lock(fd,self.binding,approval)
            finally:os.close(fd)
    def test_actual_standalone_pg_config_reload_restore_no_business_roles(self):
        self.assertEqual(os.geteuid(),0)
        token=secrets.token_hex(6);name="smarton-product-business-"+token+"-runtime"
        with tempfile.TemporaryDirectory() as td:
            src=Path(td);src.chmod(0o755);socket_parent=src/"socket-parent";socket_parent.mkdir(mode=0o700);socketdir=socket_parent/"socket";socketdir.mkdir(mode=0o700);os.chown(socketdir,70,70)
            # New local nonbusiness server leaf; no business or reviewer roles.
            ca=x509.load_pem_x509_certificate(self.server);key=rsa.generate_private_key(public_exponent=65537,key_size=2048);at=datetime.fromtimestamp(self.now,timezone.utc)
            cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])).issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=3)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False).sign(self.serverkey,hashes.SHA256())
            # Unknown role names in HBA are parsed only. The exact local peer is
            # the isolated admin account; no role or canonical schema created.
            base_hba,_=p._render_hba("10.234.23.3","10.234.23.5","10.234.23.6",p.INITIAL)
            start_hba,_=p._render_hba("10.234.23.3","10.234.23.5","10.234.23.6",p.START)
            a01_hba,_=p._render_hba("10.234.23.3","10.234.23.5","10.234.23.6",p.A01)
            initial=projection(p.INITIAL,base_hba,self.customer,self.cc)
            start=projection(p.START,start_hba,self.customer+self.start,self.cc+self.sc)
            a01=projection(p.A01,a01_hba,self.customer+self.start+self.a01,self.cc+self.sc+self.ac)
            # Immutable PG bootstrap creates smarton from the postgres database.
            # Temporary standalone config permits the SAME local peer principal
            # on bootstrap databases only; no TCP access.
            cmd("docker","run","--rm","--network","none","--entrypoint","sh",PG,"-ec","grep -Fq -- '--dbname postgres' /usr/local/bin/docker-entrypoint.sh")
            bootstrap_hba=b"local all smarton_admin peer map=product_test_business_local\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
            payload={"server.pem":cert.public_bytes(Encoding.PEM),"server.key":key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()),"client-ca.pem":self.customer,"client-crl.pem":self.cc,"pg_hba.conf":bootstrap_hba,"pg_ident.conf":b"product_test_business_local postgres smarton_admin\n","password":secrets.token_hex(32).encode()}
            for file,raw in payload.items():
                a=src/file;a.write_bytes(raw);os.chown(a,70,70);a.chmod(0o400)
            absent=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5);self.assertNotEqual(absent.returncode,0);self.assertIn(b"No such",absent.stderr)
            script='''set -eu
r=/run/smarton-product-test-business-volatile/private
install -d -o postgres -g postgres -m0700 "$r"
for f in server.pem server.key client-ca.pem client-crl.pem pg_hba.conf pg_ident.conf; do install -o postgres -g postgres -m0400 "/config/$f" "$r/$f";done
exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file="$r/server.pem" -c ssl_key_file="$r/server.key" -c ssl_ca_file="$r/client-ca.pem" -c ssl_crl_file="$r/client-crl.pem" -c hba_file="$r/pg_hba.conf" -c ident_file="$r/pg_ident.conf" -c log_statement=none'''
            try:
                ident=cmd("docker","create","--pull=never","--name",name,"--label",LABEL+"="+token,"--network","none","--tmpfs","/run/smarton-product-test-business-volatile:rw,noexec,nosuid,nodev,mode=0710,uid=0,gid=70","--mount","type=bind,source="+str(src)+",target=/config,readonly","--mount","type=bind,source="+str(socketdir)+",target=/var/run/postgresql","-e","POSTGRES_USER=smarton_admin","-e","POSTGRES_DB=smarton","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/config/password","--entrypoint","sh",PG,"-ec",script).decode().strip()
                meta=json.loads(cmd("docker","inspect",ident))[0];self.assertEqual(meta["Config"]["Labels"][LABEL],token);self.assertEqual(meta["HostConfig"]["NetworkMode"],"none");self.assertFalse(meta["HostConfig"]["PortBindings"]);cmd("docker","start",ident)
                for _ in range(80):
                    q=subprocess.run(["docker","exec","-u","postgres",ident,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && test "$(psql -XAtw -U smarton_admin -d smarton -qc "SELECT 1")" = 1'],capture_output=True,timeout=3)
                    if q.returncode==0:break
                    time.sleep(.25)
                else:
                    logs=subprocess.run(["docker","logs","--tail","30",ident],capture_output=True,timeout=5);raw=logs.stdout+b"\n"+logs.stderr
                    category="peer_or_hba_refusal" if b"pg_hba.conf rejects connection" in raw or b"no pg_hba.conf entry" in raw or b"Peer authentication failed" in raw else "certificate_refusal" if b"SSL" in raw and b"FATAL" in raw else "other"
                    self.fail("isolated standalone PG startup "+category)
                with patch.object(h,"gate"):
                    # End the local bootstrap-only config BEFORE any phase
                    # exercise. Exact old initial HBA and TLS bytes reloaded.
                    h._publish_parts(ident,h._projection_parts(initial));h._reload(name,ident,h._projection_parts(initial))
                    self.assertEqual(h._read_config(ident),h._projection_parts(initial))
                    os.chmod(socketdir,0o700);self.assertEqual(socketdir.stat().st_uid,70);self.assertEqual(socket_parent.stat().st_uid,0)
                    baseline_catalogue=actual_host.catalogue_fingerprint(name)
                    with self.assertRaises(psycopg.Error):psycopg.connect(host=str(socketdir),dbname="smarton",user="smarton_admin",connect_timeout=2)
                    h._docker_exec(ident,"0","sh","-ec",actual_host.PEER_PUBLISH,"sh","pg_ident.conf",data=actual_host.ROOT_MAP)
                    h._reload(name,ident,h._projection_parts(initial))
                    with psycopg.connect(host=str(socketdir),dbname="smarton",user="smarton_admin",connect_timeout=2) as db:
                        self.assertEqual(db.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone(),("smarton_admin","smarton_admin",True))
                    h._docker_exec(ident,"0","sh","-ec",actual_host.PEER_PUBLISH,"sh","pg_ident.conf",data=h.INITIAL_IDENT)
                    h._reload(name,ident,h._projection_parts(initial))
                    with self.assertRaises(psycopg.Error):psycopg.connect(host=str(socketdir),dbname="smarton",user="smarton_admin",connect_timeout=2)
                    self.assertTrue(h._replace_with_rollback(name,ident,initial,start))
                    self.assertTrue(h._replace_with_rollback(name,ident,start,a01))
                    # Deliberately invalid standalone HBA must be rejected by
                    # actual PG parser and exact previous configuration restored.
                    malformed=projection("invalid",b"not_a_valid_hba_rule\n",a01.client_ca,a01.client_crl)
                    with self.assertRaises(Exception):h._replace_with_rollback(name,ident,a01,malformed)
                    self.assertEqual(h._read_config(ident),h._projection_parts(a01))
                    self.assertTrue(h._replace_with_rollback(name,ident,a01,initial))
                self.assertEqual(h._read_config(ident),h._projection_parts(initial))
                q=h.read_only(name,"SELECT (count(*)=0)::text FROM pg_roles WHERE rolname IN ("+",".join("'"+x+"'" for x in sorted(set(p.START_ROLES)|set(p.A01_ROLES)|set(p.CUSTOMER_ROLES)))+")")
                self.assertEqual(q,"true");self.assertEqual(h.read_only(name,"SELECT (to_regnamespace('snapshot_v1') IS NULL)::text"),"true");self.assertEqual(actual_host.catalogue_fingerprint(name),baseline_catalogue)
                print("ACTUAL_STANDALONE_PHASE_CONFIG_RELOAD_ROLLBACK_RETIRE_ZERO_BUSINESS_ROLES",flush=True)
            finally:
                found=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5)
                if found.returncode==0:
                    meta=json.loads(found.stdout)[0];self.assertEqual(meta["Config"]["Labels"][LABEL],token);cmd("docker","rm","-f","-v",meta["Id"])
                else:self.assertIn(b"No such",found.stderr)
                absent=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5);self.assertNotEqual(absent.returncode,0);self.assertIn(b"No such",absent.stderr)
                print("ACTUAL_STANDALONE_PHASE_CONFIG_OWNED_CLEANUP_TRUE",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
