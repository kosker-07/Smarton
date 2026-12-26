"""Closed normal product package; no actual DB/issuer/authority or provider."""
import base64,hashlib,importlib.util,json,os,subprocess,tempfile,time,unittest,uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import jwt
from internal.runtime import current115_product_test_profile as p
from internal.runtime.current115_product_metadata_identity_receipt import _issuer_candidate,AUDIENCE as PRODUCTION_AUDIENCE,APPROVED_PRODUCT_ISSUER,APPROVED_PRODUCT_POLICY_SHA
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.session import VerifiedIdentity
ROOT=Path(__file__).resolve().parents[2]
MANIFEST=ROOT/"deploy/smarton/customer-current115-product-test-closed/profile.review.json"
COMPOSE=ROOT/"deploy/smarton/compose.customer-current115-product-test-closed.yaml"
def digest(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def profile(key,now):
    return dict(purpose=p.PURPOSE,profile=p.PROFILE,issuer=p.ISSUER,audience=p.AUDIENCE,customer_origin=p.CUSTOMER_ORIGIN,review_origin=p.REVIEW_ORIGIN,callback=p.CALLBACK,installer=p.INSTALLER,installer_tree=p.INSTALLER_TREE,hostinger_hold_topology=p.HOSTINGER_HOLD_TOPOLOGY,tenant="product-test-tenant",external_sub="product-test-external-reviewer",actors={k:"product-test-"+k.replace("_","-") for k in p.ROLE_FIELDS},kid="product-test-key",public_key_der=base64.b64encode(key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).decode("ascii"),not_after=now+300,test_only=True,receipt_authorized=False,execution_authorized=False)
class Source(unittest.TestCase):
    def test_exact_existing_source_topology_and_closed_new_profile(self):
        m=json.loads(MANIFEST.read_text());c=json.loads(COMPOSE.read_text())
        for path,want in m["sourcePins"].items():self.assertEqual(blob((ROOT/path).read_bytes()),want)
        spec=importlib.util.spec_from_file_location("hold",ROOT/"deploy/smarton/customer_current115_hostinger_hold_operator.py");h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
        with self.assertRaises(h.Rejected):h.validate(ROOT)
        old=json.loads((ROOT/h.MANIFEST).read_text());top=json.loads((ROOT/h.TEMPLATE).read_text())
        drift=[{"path":k,"want":v,"actual":blob((ROOT/k).read_bytes())} for k,v in old["sourcePins"].items() if blob((ROOT/k).read_bytes())!=v]
        self.assertEqual(drift,m["existingHostingerTopology"]["sourcePinDrift"])
        self.assertEqual(m["existingHostingerTopology"]["currentOperatorValidation"],"HOLD_SOURCE_PIN_DRIFT")
        self.assertEqual((len(top["services"]),len(top["volumes"]),len(top["networks"])),(8,3,7))
        self.assertTrue(all(s["entrypoint"]==["/bin/sh","-ec",h.HOLD_COMMAND] and not s.get("ports") and s["read_only"] for s in top["services"].values()))
        self.assertFalse(old["activationAuthorized"] or old["deployable"] or old["productionReady"])
        print("EXACT_EXISTING_HOSTINGER_OPERATOR_SOURCE_PIN_DRIFT_HOLD",len(drift),flush=True)
        self.assertEqual(set(c["services"]),{"product-test-observer"});s=c["services"]["product-test-observer"]
        self.assertEqual(s["network_mode"],"none");self.assertEqual(s["profiles"],["current115-product-test-closed"]);self.assertTrue(s["read_only"]);self.assertEqual(s["cap_drop"],["ALL"]);self.assertEqual(s["user"],"65534:65534")
        self.assertFalse(any(k in s for k in ("ports","env_file","environment","secrets","devices","privileged","networks")))
        self.assertEqual(len(s["volumes"]),1);self.assertEqual(s["volumes"][0]["target"],str(p.ROOT));self.assertTrue(s["volumes"][0]["read_only"]);self.assertEqual(s["volumes"][0]["bind"],{"create_host_path":False})
        self.assertFalse(m["activationAuthorized"] or m["receiptAuthorized"] or m["executionAuthorized"])
        self.assertEqual(set(m["historicalInstaller"]),{"commit","tree","phases","journalRecords"})
    def test_closed_public_profile_exact_and_negative(self):
        now=int(time.time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048);v=profile(key,now);raw=p.canonical(v)
        result=p.inspect_profile(raw,expected_sha=digest(raw),now=now)
        self.assertTrue(result.profile_validated);self.assertFalse(result.receipt_authorized or result.execution_authorized)
        for field,value in [("purpose","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"),("profile","current115-product-a01-metadata-v1"),("audience",PRODUCTION_AUDIENCE),("issuer","https://identity.smarton.4you-tech.com/realms/customer"),("test_only",False),("receipt_authorized",True),("execution_authorized",True),("not_after",now),("not_after",now+601),("callback","https://customer.product-test.smarton.invalid/other"),("public_key_der","not-public-key"),("actors",{k:"product-test-same" for k in p.ROLE_FIELDS})]:
            x=p.canonical({**v,field:value})
            with self.assertRaises(Exception):p.inspect_profile(x,expected_sha=digest(x),now=now)
        with self.assertRaises(Exception):p.inspect_profile(raw,expected_sha="0"*64,now=now)
        self.assertFalse(_issuer_candidate(p.ISSUER));self.assertNotEqual(p.AUDIENCE,PRODUCTION_AUDIENCE);self.assertIsNone(APPROVED_PRODUCT_ISSUER);self.assertIsNone(APPROVED_PRODUCT_POLICY_SHA)
    def test_actual_generated_test_identity_signature_exact_distinct_policy(self):
        # Existing verifier, only local synthetic RSA and throwaway in-memory nonce;
        # no usable identity output, callback, DB or receipt.
        now=int(time.time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048);other=rsa.generate_private_key(public_exponent=65537,key_size=2048);v=profile(key,now);nonce="N"*43
        p.inspect_profile(p.canonical(v),expected_sha=digest(p.canonical(v)),now=now)
        calls=[]
        def redeem(n):
            if n!=nonce or calls:return False
            calls.append(True);return True
        verifier=OIDCIdentityVerifier(issuer=p.ISSUER,audience=p.AUDIENCE,keys={v["kid"]:key.public_key()},bindings={v["external_sub"]:SubjectBinding(v["tenant"],v["actors"]["metadata_reviewer_actor"])},mfa_acr={"2"},redeem_nonce=redeem)
        claims=dict(iss=p.ISSUER,aud=p.AUDIENCE,sub=v["external_sub"],iat=now,auth_time=now,exp=now+120,nonce=nonce,acr="2",amr=["pwd","mfa"])
        def signed(change,private=key):return jwt.encode({**claims,**change},private,algorithm="RS256",headers={"kid":v["kid"]})
        for change,private in [({"aud":PRODUCTION_AUDIENCE},key),({"iss":"https://identity.smarton.4you-tech.com/realms/customer"},key),({"sub":"product-test-customer-external"},key),({"amr":["pwd"]},key),({"nonce":"X"*43},key),({},other)]:
            self.assertIsNone(verifier.verify(signed(change,private),expected_nonce=nonce))
        self.assertEqual(calls,[])
        identity=verifier.verify(signed({}),expected_nonce=nonce);self.assertTrue(type(identity) is VerifiedIdentity and identity.mfa and identity.subject==v["actors"]["metadata_reviewer_actor"])
        self.assertIsNone(verifier.verify(signed({}),expected_nonce=nonce));self.assertEqual(calls,[True])
        print("ACTUAL_GENERATED_DISTINCT_PRODUCT_TEST_SIGNATURE_ONLY_HOLD",flush=True)
def actual():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.environ.get("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes"
    image=os.environ["SMARTON_PRODUCT_TEST_LOCAL_IMAGE"];assert image.startswith("smarton-current115-product-test-closed:")
    def run(*args):return subprocess.run(args,capture_output=True,timeout=30)
    def inspect_image():
        r=run("docker","image","inspect",image);assert r.returncode==0;return json.loads(r.stdout)[0]
    info=inspect_image();assert info["Config"]["User"]=="65534:65534" and info["Config"]["Entrypoint"]==["/usr/bin/python3","-I","/deployment/current115-product-test-entry.py"]
    def inventory():
        r=run("docker","ps","-aq","--no-trunc");assert r.returncode==0;return set(r.stdout.splitlines())
    before=inventory();checks=[]
    with tempfile.TemporaryDirectory(prefix="product-test-closed-") as td:
        d=Path(td);os.chown(d,0,65534);d.chmod(0o750);f=d/"profile.json"
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048);raw=p.canonical(profile(key,int(time.time())))
        fd=os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:os.write(fd,raw);os.fchown(fd,0,65534);os.fchmod(fd,0o440)
        finally:os.close(fd)
        def call(label,args,*,mount=True,validated=False):
            name="product-test-closed-"+uuid.uuid4().hex
            cmd=["docker","run","--rm","--name",name,"--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_PRODUCT_METADATA_REVIEW_ENABLE=1","-e","SMARTON_CUSTOMER_IDP_ENABLE=1"]
            if mount:cmd+=["--mount","type=bind,source="+str(d)+",target="+str(p.ROOT)+",readonly"]
            q=run(*cmd,image,*args);assert q.returncode==78
            result=json.loads(q.stdout);assert result["profileValidated"] is validated and result["state"]=="HOLD_PRODUCT_TEST_NO_AUTHORITY"
            assert result["production"] is result["receiptAuthorized"] is result["executionAuthorized"] is result["databaseConnected"] is False and result["providerCalls"]==0
            checks.append(label)
        env={**os.environ,"SMARTON_PRODUCT_TEST_CLOSED_IMAGE":image,"SMARTON_PRODUCT_TEST_PUBLIC_PROFILE_ROOT":str(d)}
        q=subprocess.run(["docker","compose","-f",str(COMPOSE),"--profile","current115-product-test-closed","config","--format","json"],env=env,capture_output=True,timeout=30);assert q.returncode==0
        svc=json.loads(q.stdout)["services"];assert set(svc)=={"product-test-observer"} and svc["product-test-observer"]["network_mode"]=="none" and not svc["product-test-observer"].get("ports")
        checks.append("actual_closed_compose_config_only_no_network")
        call("actual_package_default_HOLD",[],mount=False)
        call("actual_package_ambient_enable_and_unknown_mode_HOLD",["activate"])
        call("actual_package_valid_protected_public_profile_still_HOLD",["check-profile",digest(raw)],validated=True)
        call("actual_package_wrong_digest_HOLD",["check-profile","0"*64])
        f.chmod(0o644);call("actual_package_wrong_protected_mode_HOLD",["check-profile",digest(raw)]);f.chmod(0o440)
        call("actual_package_missing_mount_HOLD",["check-profile",digest(raw)],mount=False)
    assert not d.exists() and inventory()==before and inspect_image()["Id"]==info["Id"]
    checks.append("actual_no_retained_container_source_profile_retired")
    print(json.dumps({"closed_product_test_package":True,"checks":checks,"passed":len(checks),"failed":0,"production":False,"providerCalls":0,"receipt":False,"database":False,"activeService":False},sort_keys=True))
if __name__=="__main__":
    import sys
    if sys.argv[1:]==["--actual-image"]:actual()
    else:unittest.main(verbosity=2)
