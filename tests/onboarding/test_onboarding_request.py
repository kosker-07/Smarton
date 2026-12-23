import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"deploy/smarton"))
from onboard_customer import request_digests,connect_config,CA
from unittest.mock import patch

def encode(obj):return json.dumps(obj).encode()
def fixture():
    return ({"issuer":"https://issuer.invalid","authorization_endpoint":"https://issuer.invalid/auth",
      "token_endpoint":"https://issuer.invalid/token","jwks_endpoint":"https://issuer.invalid/jwks",
      "client_id":"fixture","provider_ref":"fixture","keys":{},"bindings":{"external-fixture":{"tenant":"T","subject":"S"}},"mfa_acr":["mfa"]},
      {"approval_nonce":"a"*64,"owner_evidence_sha256":"b"*64,"provider_ref":"fixture",
       "external_subject":"external-fixture","tenant":"T","subject":"S"})

class OnboardingRequestTests(unittest.TestCase):
    def test_exact_digests(self):
        p,r=fixture()
        a=request_digests(encode(p),encode(r))
        self.assertEqual(a[3:],("T","S"))
        self.assertTrue(all(type(x) is bytes and len(x)==32 for x in a[:3]))
        self.assertEqual(a,request_digests(encode(p),encode(r)))
    def test_scope_mismatch(self):
        p,r=fixture()
        for key in ("tenant","subject","external_subject","provider_ref"):
            changed=dict(r,**{key:"other"})
            with self.assertRaises(ValueError):request_digests(encode(p),encode(changed))
    def test_reject_ambiguous_duplicate_mapping(self):
        p,r=fixture()
        p["bindings"]["second"]={"tenant":"T","subject":"S"}
        with self.assertRaises(ValueError):request_digests(encode(p),encode(r))
    def test_audit_and_nonce_are_bound(self):
        p,r=fixture();a=request_digests(encode(p),encode(r))
        self.assertNotEqual(a[0],request_digests(encode(p),encode(dict(r,owner_evidence_sha256="c"*64)))[0])
        self.assertNotEqual(a[0],request_digests(encode(p),encode(dict(r,approval_nonce="c"*64)))[0])
        self.assertNotEqual(a[0],request_digests(encode(p)+b" ",encode(r))[0])
    def test_reject_duplicate_key_or_unapproved_fields(self):
        p,r=fixture()
        with self.assertRaises(ValueError): request_digests(encode(p),encode(r)[:-1]+b',"tenant":"T"}')
        with self.assertRaises(ValueError): request_digests(encode(p),encode(dict(r,member_role="owner")))
    def test_dsn_exact_private_endpoint_and_timeout(self):
        role="tenant_onboarding_runtime"
        base={"host":"smarton-db","dbname":"smarton","user":role,"password":"x"*32,"sslmode":"verify-full","sslrootcert":CA}
        with patch.dict("os.environ",{},clear=True):
            config=connect_config(b"fixture",role,lambda _:dict(base))
            self.assertEqual((config["port"],config["connect_timeout"]),("5432","5"))
            for key,value in (("host","elsewhere.invalid"),("port","5433"),("connect_timeout","0"),("connect_timeout","60"),("password","x"),("user","snapshot_owner"),("sslmode","require"),("options","foo")):
                with self.assertRaises(ValueError):connect_config(b"fixture",role,lambda _:dict(base,**{key:value}))
        with patch.dict("os.environ",{"PGHOST":"evil"},clear=True):
            with self.assertRaises(ValueError):connect_config(b"fixture",role,lambda _:dict(base))
    def test_reject_non_https_issuer(self):
        p,r=fixture()
        p["issuer"]="http://issuer.invalid"
        with self.assertRaises(ValueError):request_digests(encode(p),encode(r))

if __name__=="__main__":unittest.main()
