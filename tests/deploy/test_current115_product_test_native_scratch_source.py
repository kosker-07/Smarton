"""No native issuer/app startup. Exact source and local operator/cleanup proof."""
import os,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.current115_product_test_native_identity import FIXED_ACTORS,ROLE_FIELDS,need
from internal.runtime.current115_product_test_native_app import LocalPrecursorStore,token
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE
from current115_product_test_native_scratch import cert_pair,check_cert,protected_read,cleanup_reserved,root_guard,REVIEWED_SCRATCH_PINS,LABEL,cmd,network_pairs,owned,exact_network,inspect_resource
from current115_product_test_native_scratch_supervisor import observed_phase,local_counts
from current115_product_test_native_browser_child import PHASES
class Cases(unittest.TestCase):
    def test_actual_distinct_cert_sans_and_wrong_ca(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);a=cert_pair(r,"issuer",["identity.product-review.smarton.invalid"]);b=cert_pair(r,"ui",["customer.product-test.smarton.invalid","product-review.smarton.invalid"])
            self.assertNotEqual(check_cert(a[0].read_bytes(),a[1].read_bytes(),["identity.product-review.smarton.invalid"]),check_cert(b[0].read_bytes(),b[1].read_bytes(),["customer.product-test.smarton.invalid","product-review.smarton.invalid"]))
            with self.assertRaises(Exception):check_cert(b[0].read_bytes(),a[1].read_bytes(),["identity.product-review.smarton.invalid"])
            with self.assertRaises(Exception):check_cert(a[0].read_bytes(),a[1].read_bytes(),["identity.other.invalid"])
            self.assertEqual(REVIEWED_SCRATCH_PINS,())
            with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes"}):
                with self.assertRaises(Exception):root_guard()
    def test_actual_readonly_supervisor_counts_local_two_precursors(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);root.chmod(0o755);state=root/"state";state.mkdir();os.chown(state,65534,65534);state.chmod(0o700);p=state/"precursor.sqlite";actors={k:FIXED_ACTORS.get(k,"product-test-"+k.replace("_","-")) for k in ROLE_FIELDS}
            r,w=os.pipe();ar,aw=os.pipe();pid=os.fork()
            if pid==0:
                try:
                    os.close(r);os.close(aw);os.setgroups([]);os.setgid(65534);os.setuid(65534)
                    store=LocalPrecursorStore(p);key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
                    def event(i):
                        os.write(w,bytes([i]));assert os.read(ar,1)==b"y"
                    for i,mode,aud,actor in ((0,"customer",CUSTOMER_AUDIENCE,actors["customer_subject"]),(2,"reviewer",AUDIENCE,actors["metadata_reviewer_actor"])):
                        now=int(time.time());binding=token();s,n,_=store.begin(mode,binding,now+120);store.claim(mode,binding,s)
                        sub=mode+"-synthetic";v=OIDCIdentityVerifier(issuer=ISSUER,audience=aud,keys={"k":key.public_key()},bindings={sub:SubjectBinding("product-test-tenant",actor)},mfa_acr={"2"},redeem_nonce=lambda x:store.redeem(mode,x))
                        identity=v.verify(jwt.encode(dict(iss=ISSUER,aud=aud,sub=sub,iat=now,auth_time=now,exp=now+120,nonce=n,acr="2",amr=["pwd","mfa"]),key,algorithm="RS256",headers={"kid":"k"}),expected_nonce=n)
                        cookie=store.session(mode,identity,actor,"product-test-tenant",now+120);f,c=store.open_form(mode,cookie,actor);event(i)
                        store.consume(mode,cookie,actor,f,c,("CONSENT_PRECURSOR" if i==0 else "REVIEW_PRECURSOR"));event(i+1)
                    os._exit(0)
                except BaseException:os._exit(1)
            os.close(w);os.close(ar)
            try:
                for i,phase in enumerate(PHASES):
                    self.assertEqual(os.read(r,1),bytes([i]));self.assertTrue(observed_phase(p,phase,actors))
                    with self.assertRaises(Exception):observed_phase(p,PHASES[(i+1)%4],actors)
                    os.write(aw,b"y")
                self.assertEqual(os.waitpid(pid,0)[1],0);pid=None
                self.assertTrue(observed_phase(p,PHASES[-1],actors));print("ACTUAL_ROOT_READONLY_PRECURSOR_PHASES_4_NO_PRODUCT_RECEIPT",flush=True)
            finally:
                os.close(r);os.close(aw)
                if pid is not None:
                    try:os.kill(pid,9)
                    except ProcessLookupError:pass
                    os.waitpid(pid,0)
    def test_internal_network_missing_gateway_only_or_exact(self):
        base={"Id":"id","Internal":True,"Driver":"bridge","IPAM":{"Config":[{"Subnet":"10.234.1.0/28"}]},"Containers":{}}
        for gateway in (None,"10.234.1.1","10.234.1.8"):
            item={**base,"IPAM":{"Config":[{"Subnet":"10.234.1.0/28",**({"Gateway":gateway} if gateway is not None else {})}]}}
            with patch("current115_product_test_native_scratch.owned",return_value=item):
                if gateway=="10.234.1.8":
                    with self.assertRaises(Exception):exact_network("n","id","scope","10.234.1.0/28",{})
                else:self.assertEqual(exact_network("n","id","scope","10.234.1.0/28",{}),item)
    def test_exact_reserved_cleanup_attempts_all_and_rejects_unowned(self):
        calls=[]
        def fake(cmd,kind,name,label,value):
            calls.append((kind,name,label,value))
            if name=="wrong":raise ValueError()
        with patch("current115_product_test_native_scratch.remove_labeled",side_effect=fake):
            with self.assertRaises(Exception):cleanup_reserved([("container","wrong"),("volume","owned"),("network","owned")],"test")
        self.assertEqual([x[0] for x in calls],["container","volume","network"])
def actual_cleanup():
    import secrets
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.environ.get("SMARTON_PRODUCT_TEST_NATIVE_SCRATCH_CLEANUP_ONLY")=="yes"
    label=secrets.token_hex(6);name="smarton-product-test-cleanup-"+label;n=network_pairs()[0]
    network=name+"-network";volume=name+"-volume";items=[("volume",volume),("network",network)]
    assert all(inspect_resource(k,x) is None for k,x in items)
    try:
        cmd("docker","network","create","--internal","--subnet",str(n),"--label",LABEL+"="+label,network)
        cmd("docker","volume","create","--label",LABEL+"="+label,volume)
        exact_network(network,owned("network",network,label)["Id"],label,str(n),{})
        try:cleanup_reserved(items,"wrong-owner")
        except Exception:pass
        else:raise AssertionError("unowned cleanup accepted")
        assert all(inspect_resource(k,x) is not None for k,x in items)
    finally:cleanup_reserved(items,label)
    assert all(inspect_resource(k,x) is None for k,x in items)
    print("ACTUAL_EMPTY_PRIVATE_NETWORK_VOLUME_OWNED_RETIREMENT_NO_CONTAINERS",flush=True)
if __name__=="__main__":
    import sys
    if sys.argv[1:]==["--actual-cleanup"]:actual_cleanup()
    else:unittest.main(verbosity=2)
