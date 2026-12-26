"""Actual immutable private operator prestage; no DB or business authority."""
import ast,json,os,secrets,stat,subprocess,sys,tempfile,time,unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from tests.deploy import current115_product_test_operator_prestage as staged
from tests.deploy.current115_product_test_peer_root_operator import compile_peer_operator
from tests.deploy.current115_product_test_native_scratch import inspect_resource,remove_labeled,network_pairs
LABEL="smarton.scratch.operator-prestage-review"
def cmd(*args,timeout=20):
    q=subprocess.run(args,capture_output=True,timeout=timeout)
    if q.returncode!=0:raise RuntimeError("isolated operator prestage HOLD")
    return q.stdout
def materials():
    at=datetime.now(timezone.utc);key=rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture-prestage-ca")])
    ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=4)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(key,hashes.SHA256())
    leaf=rsa.generate_private_key(public_exponent=65537,key_size=2048);subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"customer_strategy_starter")])
    cert=x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(leaf.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=4)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False).sign(key,hashes.SHA256())
    return ca.public_bytes(Encoding.PEM).decode("ascii"),cert.public_bytes(Encoding.PEM).decode("ascii"),leaf.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()).decode("ascii")
def elapsed_ms(t):return min(300000,max(0,round((time.monotonic()-t)*1000)))
def safe_failure(raw,source):
    if type(raw) is not bytes or not 0<len(raw)<=256:return None
    try:
        v=json.loads(raw.decode("ascii"))
        if type(v) is not dict or set(v)!={"fixture_failure","line"} or type(v["fixture_failure"]) is not str or type(v["line"]) is not int:return None
        if raw!=(json.dumps({"fixture_failure":v["fixture_failure"],"line":v["line"]})+"\n").encode("ascii"):return None
        kind=v["fixture_failure"] if v["fixture_failure"] in ("AssertionError","ValueError","OSError","PermissionError","FileNotFoundError","RuntimeError","TypeError","NameError","ModuleNotFoundError") else "other"
        return {"category":kind,"generated_line":v["line"] if 1<=v["line"]<=len(source.splitlines()) else None}
    except Exception:return None
class Cases(unittest.TestCase):
    def test_actual_stage_once_two_fresh_private_child_calls_and_cleanup(self):
        self.assertTrue(os.geteuid()==0 and os.getenv("SMARTON_OPERATOR_PRESTAGE_DISPOSABLE_ONLY")=="yes")
        token=secrets.token_hex(6);net_name="smarton-operator-prestage-test-"+token;net,_=network_pairs()
        peer=str(net.network_address+13);db=str(net.network_address+10);gw=str(net.network_address+1)
        params=dict(start_peer_ip=peer,db_ip=db,private_cidr=str(net),issuer_dn="/CN=fixture-prestage-ca")
        self.assertIsNone(inspect_resource("network",net_name));created=False;stage=None
        with tempfile.TemporaryDirectory(prefix="smarton-operator-prestage-test-") as td:
            work=Path(td)/("smarton-product-business-"+token);work.mkdir(mode=0o700)
            try:
                # Exact source/venv preparation happens before there is any
                # invocation plan or credential. Stage once, no role/DB.
                t=time.monotonic();stage=staged.prepare_operator_stage(work,**params);prepare_ms=elapsed_ms(t)
                launcher=staged.verify_prepared_operator_stage(stage,work=work,**params,full=True)
                old_process,old_fixture=compile_peer_operator(**params)
                new_fixture=launcher.read_text()
                def function(src,n):return next(ast.dump(x,include_attributes=False) for x in ast.parse(src).body if isinstance(x,ast.FunctionDef) and x.name==n)
                self.assertEqual(function(old_fixture,"launch"),function(new_fixture,"launch"))
                self.assertNotIn("shutil.copytree",new_fixture)
                self.assertEqual((stage.root/"app/internal/runtime/customer_strategy_operator_process.py").read_text(),old_process)
                self.assertEqual(set(os.listdir(stage.root)),{"app","runtime","launch.py"})
                for d in (stage.root/"app",stage.root/"runtime"):self.assertEqual(stat.S_IMODE(d.stat().st_mode),0o555)
                self.assertEqual(stat.S_IMODE((stage.root/"app/internal/runtime/customer_strategy_operator_process.py").stat().st_mode),0o444)
                python=(stage.root/"runtime/bin/python").resolve(strict=True);self.assertTrue(python.is_relative_to(stage.root/"runtime"));self.assertEqual(staged.file_identity(python,0o555),staged.file_sha(Path(sys.executable).resolve(strict=True)))
                # Exact child UID can execute/read but not write the staged
                # app/venv or stage root. No credential or approval present.
                cmd("setpriv","--reuid","42171","--regid","42171","--clear-groups","sh","-ec",'test -r "$1" && test -x "$2" && test ! -w "$1" && test ! -w "$3"',"sh",str(stage.root/"app/internal/runtime/customer_strategy_operator_process.py"),str(stage.root/"runtime/bin/python"),str(stage.root))
                record=work/staged.MANIFEST;record.chmod(0o644)
                with self.assertRaises(ValueError):staged.verify_prepared_operator_stage(stage,work=work,**params)
                record.chmod(0o400)
                cmd("docker","network","create","--internal","--subnet",str(net),"--gateway",gw,"--label",LABEL+"="+token,net_name);created=True
                n=inspect_resource("network",net_name);self.assertTrue(n["Internal"]);self.assertFalse(n.get("Containers"))
                ca,cert,key=materials();durations=[]
                for variant in ("wrong_uid","normal"):
                    # New isolated synthetic one-shot plan/FD credentials on
                    # every invocation. Not any business request or lease.
                    expiry=int(time.time())+120
                    plan={"purpose":"product-test-strategy-operator-once-v1","mode":"start","subject":"isolated-prestage-test","expires_at":expiry,"request_key":secrets.token_hex(24),"minutes":240}
                    payload=staged.canonical(dict(fixture="disposable-product-test-strategy-operator-mtls-v1",plan=plan,variant=variant,password="fixture_"+secrets.token_hex(32),ca=ca,cert=cert,key=key))
                    t=time.monotonic();script=staged.verify_prepared_operator_stage(stage,work=work,**params);q=subprocess.run([sys.executable,"-B",str(script)],input=payload,capture_output=True,timeout=90,env=os.environ);durations.append(elapsed_ms(t))
                    if q.returncode!=0 or len(q.stdout)>4096:
                        print(json.dumps({"isolated_prestaged_operator_hold":True,"variant":variant,"failure":safe_failure(q.stdout,new_fixture)},sort_keys=True),flush=True)
                        self.fail("isolated prestaged root child HOLD")
                    self.assertEqual(json.loads(q.stdout),{"outcome":"HOLD","actual_root_fd_process":True})
                    self.assertLess(time.time(),expiry)
                self.assertEqual(staged.verify_prepared_operator_stage(stage,work=work,**params,full=True),launcher)
                self.assertFalse(inspect_resource("network",net_name).get("Containers"))
                print(json.dumps({"actual_operator_preparation_once":True,"prepare_ms":prepare_ms,"fresh_child_invocation_ms":durations,"actual_child_calls":2,"providerCalls":0,"production":False},sort_keys=True),flush=True)
                print("ACTUAL_PRESTAGED_PRIVATE_ROOT_OPERATOR_NEGATIVES_ZERO_TARGET",flush=True)
            finally:
                if created:remove_labeled(cmd,"network",net_name,LABEL,token)
                self.assertIsNone(inspect_resource("network",net_name))
                if stage is not None:self.assertTrue(staged.retire_operator_stage(stage));self.assertFalse(stage.root.exists())
                print("ACTUAL_PRESTAGED_PRIVATE_ROOT_OPERATOR_OWNED_CLEANUP",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
