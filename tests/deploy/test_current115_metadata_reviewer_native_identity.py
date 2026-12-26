"""Synthetic offline reviewer auth contract, never a real metadata decision."""
import io,json,os,secrets,subprocess,sys,tarfile,time,unittest
from pathlib import Path
from dataclasses import replace
from urllib.parse import urlsplit,parse_qs
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.runtime import current115_metadata_reviewer_native_identity as r
from internal.auth.session import VerifiedIdentity

class ReviewerIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.now=int(time.time())
        self.binding=r.ReviewerBinding("fixture-tenant-a","11111111-2222-4333-8444-555555555555","fixture-independent-metadata-reviewer","fixture-customer","fixture-owner","fixture-operator","fixture-worker","fixture-launch-reviewer","fixture-a15-reviewer","fixture-proposed-broker")
        self.nonce1="n"*43;self.nonce2="s"*43
        self.open={(r.INITIAL_AUTH,self.nonce1),(r.DECISION_STEP_UP,self.nonce2)}
        self.calls=[]
        def redeem(purpose,nonce):
            self.calls.append((purpose,nonce))
            pair=(purpose,nonce)
            if pair not in self.open:return False
            self.open.remove(pair);return True
        self.v=r.ReviewerNativeIdentityVerifier(binding=self.binding,keys={"review-fixture-key":self.key.public_key()},redeem_nonce=redeem,clock=lambda:self.now)
    def token(self,**overrides):
        c={"iss":r.ISSUER,"sub":self.binding.external_sub,"aud":r.AUDIENCE,"azp":r.AUDIENCE,"exp":self.now+60,"iat":self.now,"auth_time":self.now-1,"nonce":self.nonce1,"acr":"2","amr":["pwd","mfa"]}
        c.update(overrides)
        return jwt.encode(c,self.key,algorithm="RS256",headers={"kid":"review-fixture-key"})
    def test_exact_disabled_native_profile(self):
        report=r.validate_closed_profile()
        self.assertTrue(report["sourceVerified"] and report["nativeIdentityOnly"] and report["syntheticFixtureOnly"])
        self.assertFalse(report["activationAuthorized"] or report["actualReviewerIdentity"] or report["actualActionReceipt"] or report["actualMetadataDecision"] or report["brokerEpoch"] or report["production"])
    def test_exact_fixed_auth_url_no_decision_scope(self):
        for purpose in r.AUTH_PURPOSES:
            parsed=urlsplit(r.reviewer_authorization_url(purpose=purpose,server_state="a"*43,server_nonce="b"*43,pkce_challenge="c"*43))
            self.assertEqual(parsed.scheme,"https")
            self.assertEqual(parsed.netloc,"identity.metadata-reviewer.smarton.invalid")
            self.assertEqual(parsed.path,"/realms/smarton-metadata-reviewers-fixture/protocol/openid-connect/auth")
            self.assertEqual(parse_qs(parsed.query),{"response_type":["code"],"client_id":[r.AUDIENCE],"redirect_uri":[r.CALLBACK],"scope":["openid"],"state":["a"*43],"nonce":["b"*43],"code_challenge":["c"*43],"code_challenge_method":["S256"],"prompt":["login"],"max_age":["0"],"acr_values":["2"]})
        for d in (dict(purpose="APPROVE_METADATA_ONLY",server_state="a"*43,server_nonce="b"*43,pkce_challenge="c"*43),dict(purpose=r.INITIAL_AUTH,server_state="a"*43,server_nonce="a"*43,pkce_challenge="c"*43),dict(purpose=r.INITIAL_AUTH,server_state="a"*43,server_nonce="b"*43,pkce_challenge="short")):
            with self.assertRaises(ValueError):r.reviewer_authorization_url(**d)
    def test_independent_mapping_disallows_all_other_actors(self):
        for x in (self.binding.customer_subject,self.binding.owner_actor,self.binding.operator_actor,self.binding.worker_actor,self.binding.launch_reviewer_actor,self.binding.a15_reviewer_actor,self.binding.proposed_broker_actor):
            with self.subTest(actor=x),self.assertRaises(ValueError):replace(self.binding,reviewer_actor=x)
        with self.assertRaises(ValueError):replace(self.binding,external_sub="customer-browser-subject")
    def test_synthetic_initial_and_separate_stepup_auth_identity_only(self):
        first=self.v.verify(self.token(),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce1)
        self.assertEqual(first,VerifiedIdentity(self.binding.tenant,self.binding.reviewer_actor,True))
        self.assertIsNone(self.v.verify(self.token(),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce1))
        self.assertIsNone(self.v.verify(self.token(),purpose=r.DECISION_STEP_UP,expected_nonce=self.nonce2))
        self.assertIsNone(self.v.verify(self.token(nonce=self.nonce2),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce2))
        second=self.v.verify(self.token(nonce=self.nonce2),purpose=r.DECISION_STEP_UP,expected_nonce=self.nonce2)
        self.assertEqual(second,first)
        self.assertFalse(hasattr(second,"decision") or hasattr(second,"approval"))
        self.assertIsNone(self.v.verify(self.token(nonce=self.nonce2),purpose=r.DECISION_STEP_UP,expected_nonce=self.nonce2))
        self.assertEqual(self.open,set())
    def test_foreign_issuer_audience_or_mfa_and_action_claims_refused(self):
        cases=(
            {"iss":"https://identity.smarton.4you-tech.com/realms/smarton-customers"},
            {"iss":"https://identity.smarton.4you-tech.com/realms/smarton-ga4-consent"},
            {"aud":"smarton-customer-panel"},{"aud":"smarton-ga4-consent"},{"aud":[r.AUDIENCE,"account"]},{"azp":"other"},
            {"sub":"11111111-2222-4333-8444-555555555556"},{"acr":"1"},{"amr":["pwd"]},{"amr":["mfa"]},{"amr":["pwd","mfa","mfa"]},
            {"auth_time":self.now-301},{"exp":self.now-1},{"nonce":"x"*43},
            {"review_decision":"APPROVE_METADATA_ONLY"},{"reviewer_actor":"fixture-owner"},{"broker_epoch":1},{"approved":True})
        for overrides in cases:
            with self.subTest(case=tuple(overrides)):
                self.assertIsNone(self.v.verify(self.token(**overrides),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce1))
        self.assertEqual(self.calls,[])
        self.assertEqual(len(self.open),2)
    def test_missing_or_failed_trusted_nonce_gate_refuses_authentication(self):
        deny=r.ReviewerNativeIdentityVerifier(binding=self.binding,keys={"review-fixture-key":self.key.public_key()},redeem_nonce=lambda purpose,nonce:False)
        self.assertIsNone(deny.verify(self.token(),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce1))
        bad=r.ReviewerNativeIdentityVerifier(binding=self.binding,keys={"review-fixture-key":self.key.public_key()},redeem_nonce=lambda purpose,nonce:1)
        self.assertIsNone(bad.verify(self.token(),purpose=r.INITIAL_AUTH,expected_nonce=self.nonce1))
        self.assertIsNone(self.v.verify(self.token(),purpose="APPROVE_METADATA_ONLY",expected_nonce=self.nonce1))

def actual_cold_image():
    """Disposable hosted CI package build only; never import/enable realm."""
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_REVIEWER_IDENTITY_COLD_ONLY")=="yes"
    assert r.validate_closed_profile()["state"]=="HOLD"
    root=Path(__file__).resolve().parents[2]
    package=root/"deploy/smarton/customer-metadata-reviewer-fixture-idp"
    label="smarton-reviewer-cold-"+secrets.token_hex(6);tag=label+":review"
    checks=[]
    def check(name,ok):
        assert ok is True and name not in checks,name;checks.append(name)
    def call(*args,timeout=600):
        p=subprocess.run(args,capture_output=True,timeout=timeout)
        if p.returncode!=0:
            print(json.dumps({"cold_package_command_failed":args[:2],"returncode":p.returncode}),flush=True)
            raise AssertionError("cold_package_command")
        return p.stdout
    def state():
        return tuple(frozenset(call("docker",*args).splitlines()) for args in (("ps","-aq","--no-trunc"),("volume","ls","-q"),("network","ls","-q","--no-trunc")))
    before=state()
    check("cold_new_image_tag_absent",subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode!=0)
    cid=None
    try:
        call("docker","build","-q","--label","smarton.reviewer.fixture="+label,"-t",tag,str(package))
        meta=json.loads(call("docker","image","inspect",tag))[0]
        check("actual_optimized_image_dedicated_nonroot_entry",meta["Config"]["User"]=="1000:0" and meta["Config"]["Entrypoint"]==["/opt/keycloak/smarton-metadata-reviewer-fixture/entry.sh"])
        cid=call("docker","create","--network","none","--read-only","--label","smarton.reviewer.fixture="+label,tag).decode().strip()
        info=json.loads(call("docker","inspect",cid))[0]
        check("actual_stopped_container_private_no_published_ports",info["State"]["Running"] is False and info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"])
        assets={"smarton-metadata-reviewers-fixture-realm.json":("/opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json",0o444),"activation-scope.txt":("/opt/keycloak/smarton-metadata-reviewer-fixture/activation-scope.txt",0o444),"entry.sh":("/opt/keycloak/smarton-metadata-reviewer-fixture/entry.sh",0o555)}
        for source,(dest,mode) in assets.items():
            raw=call("docker","cp",cid+":"+dest,"-")
            with tarfile.open(fileobj=io.BytesIO(raw),mode="r:*") as t:
                members=t.getmembers();check("actual_exact_image_asset_"+source,len(members)==1 and members[0].isfile() and members[0].mode&0o777==mode and t.extractfile(members[0]).read()==(package/source).read_bytes())
        call("docker","rm","-v",cid);cid=None
        for extra,name in (([],"default"),(["-e","SMARTON_METADATA_REVIEWER_IDP_ENABLE=1"],"enable_without_review")):
            p=subprocess.run(["docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",*extra,tag],capture_output=True,timeout=30)
            check("actual_cold_"+name+"_unconditional_HOLD",p.returncode==78 and p.stdout==b"" and p.stderr==b"SMARTon current115 metadata reviewer identity fixture HOLD\n")
    finally:
        if cid:
            row=json.loads(call("docker","inspect",cid))[0];assert row["Config"]["Labels"]["smarton.reviewer.fixture"]==label and not row["State"]["Running"]
            call("docker","rm","-v",cid)
        if subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode==0:
            row=json.loads(call("docker","image","inspect",tag))[0];assert row["Config"]["Labels"]["smarton.reviewer.fixture"]==label
            call("docker","image","rm",tag)
        check("cold_cleanup_no_new_container_volume_network_or_tag",state()==before and subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode!=0)
    print(json.dumps({"actual_current115_native_reviewer_cold_package":True,"passed":len(checks),"failed":0,"checks":checks,"nativeRealmActivated":False,"actualMetadataDecision":False,"actualBrokerEpoch":False,"providerCalls":0,"production":False},sort_keys=True),flush=True)
if __name__=="__main__":
    if sys.argv[1:]==["--actual-cold-image"]:actual_cold_image()
    else:unittest.main()

