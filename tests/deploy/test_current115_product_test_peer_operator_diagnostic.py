"""Actual private root-FD child diagnostic, no business DB/authority.
One exact owned internal network with no target/listener; wrong UID stops
before connection, normal synthetic child may reach only closed private IP.
"""
import ast,json,os,secrets,subprocess,sys,tempfile,time,unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from tests.deploy import current115_product_test_peer_root_operator as op
from tests.deploy.current115_product_test_native_scratch import inspect_resource,remove_labeled,network_pairs
LABEL="smarton.scratch.peer-operator-child-diag"
def cmd(*args,timeout=20):
    p=subprocess.run(args,capture_output=True,timeout=timeout)
    if p.returncode!=0:raise RuntimeError("isolated peer operator diagnostic HOLD")
    return p.stdout
HARNESS_FAILURE_TYPES=frozenset(("AssertionError","ValueError","TypeError","OSError","PermissionError","FileNotFoundError","RuntimeError","JSONDecodeError","ImportError","ModuleNotFoundError","KeyError","IndexError","AttributeError","CalledProcessError","TimeoutExpired"))
def harness_failure_record(raw,fixture):
    if type(raw) is not bytes or not 0<len(raw)<=256:return None
    try:
        v=json.loads(raw.decode("ascii"))
        if type(v) is not dict or set(v)!={"fixture_failure","line"} or type(v["fixture_failure"]) is not str or v["fixture_failure"] not in HARNESS_FAILURE_TYPES or type(v["line"]) is not int or not 1<=v["line"]<=len(fixture.splitlines()):return None
        if raw!=(json.dumps({"fixture_failure":v["fixture_failure"],"line":v["line"]})+"\n").encode("ascii"):return None
        # Only fixed generated harness functions, not a raw source line.
        phase="other"
        for node in ast.parse(fixture).body:
            if isinstance(node,ast.FunctionDef) and node.name in ("launch","main","elapsed_class") and node.lineno<=v["line"]<=node.end_lineno:phase=node.name
        return {"fixture_failure":v["fixture_failure"],"line":v["line"],"phase":phase}
    except Exception:return None
def material():
    at=datetime.now(timezone.utc);key=rsa.generate_private_key(public_exponent=65537,key_size=2048);ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture-peer-diagnostic-ca")])
    ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=4)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(key,hashes.SHA256())
    leaf=rsa.generate_private_key(public_exponent=65537,key_size=2048);subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"customer_strategy_starter")])
    cert=x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(leaf.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=4)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False).sign(key,hashes.SHA256())
    return ca.public_bytes(Encoding.PEM).decode("ascii"),cert.public_bytes(Encoding.PEM).decode("ascii"),leaf.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()).decode("ascii")
class Cases(unittest.TestCase):
    def test_exact_generated_source_and_finite_schema(self):
        process,fixture=op.compile_peer_operator(start_peer_ip="10.234.23.5",db_ip="10.234.23.2",private_cidr="10.234.23.0/28",issuer_dn="/CN=fixture-peer-diagnostic-ca")
        compile(process,"<private-process>","exec");compile(fixture,"<private-fixture>","exec")
        line=next(n.lineno for n in ast.parse(fixture).body if isinstance(n,ast.FunctionDef) and n.name=="launch")
        self.assertEqual(harness_failure_record((json.dumps({"fixture_failure":"AssertionError","line":line})+"\n").encode(),fixture),{"fixture_failure":"AssertionError","line":line,"phase":"launch"})
        for raw in (b"private",b'{"fixture_failure":"RawSecret","line":1}',b'{"fixture_failure":"AssertionError","line":999999}',b'{"fixture_failure":"AssertionError","line":1,"raw":"private"}'):
            self.assertIsNone(harness_failure_record(raw,fixture))
        self.assertIn("customer strategy operator: '+outcome+'|'+_stage+'|'+_expiry()",process)
        self.assertIn("need(start.ready() and clock()<p['expires_at'])",process)
        self.assertIn("outcome=start.start(p['request_key'],p['minutes'])",process)
        self.assertIn("d['hostaddr']==START_PEER",process)
        self.assertIn("os.setgid(uid);os.setuid(uid)",fixture)
        v={"outcome":"HOLD","actual_root_fd_process":True,"child_stage":"uid_match","child_expiry":"over15","copy_class":"1to5","child_class":"under1"}
        self.assertTrue(op.validate_child_result(v))
        self.assertTrue(op.validate_operator_observation(v|{"mode":"start","variant":"wrong_uid","before_expiry":"over15","after_expiry":"over15"}))
        for bad in (v|{"child_stage":"raw"},v|{"secret":"private"},v|{"child_expiry":"raw"},v|{"copy_class":"raw"},v|{"outcome":"UNKNOWN"}):self.assertFalse(op.validate_child_result(bad))
    def test_actual_private_child_uid_and_closed_target_fixed_markers(self):
        self.assertTrue(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PEER_OPERATOR_DIAGNOSTIC_DISPOSABLE_ONLY")=="yes")
        token=secrets.token_hex(6);net_name="smarton-peer-operator-diag-"+token;net,_=network_pairs();gw=str(net.network_address+1);peer=str(net.network_address+5);db=str(net.network_address+2)
        self.assertIsNone(inspect_resource("network",net_name));created=False
        with tempfile.TemporaryDirectory(prefix="smarton-peer-operator-diagnostic-") as td:
            root=Path(td);root.chmod(0o700)
            try:
                cmd("docker","network","create","--internal","--subnet",str(net),"--gateway",gw,"--label",LABEL+"="+token,net_name);created=True
                n=inspect_resource("network",net_name);self.assertEqual(n["Labels"][LABEL],token);self.assertTrue(n["Internal"]);self.assertFalse(n.get("Containers"))
                _,fixture=op.compile_peer_operator(start_peer_ip=peer,db_ip=db,private_cidr=str(net),issuer_dn="/CN=fixture-peer-diagnostic-ca")
                file=root/"operator.py";file.write_text(fixture);file.chmod(0o400)
                ca,cert,key=material()
                for variant,expected_stage in (("wrong_uid","uid_match"),("normal","connect")):
                    plan={"purpose":"product-test-strategy-operator-once-v1","mode":"start","subject":"isolated-diagnostic-subject","expires_at":int(time.time())+120,"request_key":"a"*48,"minutes":240}
                    data=json.dumps(dict(fixture="disposable-product-test-strategy-operator-mtls-v1",plan=plan,variant=variant,password="fixture_"+secrets.token_hex(32),ca=ca,cert=cert,key=key),separators=(",",":")).encode()
                    q=subprocess.run([sys.executable,"-B",str(file)],input=data,capture_output=True,timeout=90,env={**os.environ,"SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"})
                    if q.returncode!=0 or len(q.stdout)>4096:
                        print(json.dumps({"actual_private_peer_operator_harness_hold":True,"variant":variant,"failure":harness_failure_record(q.stdout,fixture)},sort_keys=True),flush=True)
                        self.fail("isolated private child harness HOLD")
                    try:v=json.loads(q.stdout)
                    except ValueError:self.fail("isolated private child output shape HOLD")
                    self.assertTrue(op.validate_child_result(v))
                    print(json.dumps({"actual_private_peer_operator_diagnostic":True,"variant":variant,**v},sort_keys=True),flush=True)
                    self.assertEqual(v["outcome"],"HOLD");self.assertEqual(v["child_stage"],expected_stage)
                self.assertFalse(inspect_resource("network",net_name).get("Containers"))
                print("ACTUAL_PRIVATE_PEER_OPERATOR_CHILD_DIAGNOSTIC_ZERO_TARGET",flush=True)
            finally:
                if created:remove_labeled(cmd,"network",net_name,LABEL,token)
                self.assertIsNone(inspect_resource("network",net_name))
                print("ACTUAL_PRIVATE_PEER_OPERATOR_DIAGNOSTIC_OWNED_CLEANUP",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
