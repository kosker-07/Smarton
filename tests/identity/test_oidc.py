import base64
import json
import time
import unittest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from internal.auth.oidc_identity import OIDCIdentityVerifier, SubjectBinding

ISS = "https://identity.example.invalid/tenant"
AUD = "smarton-customer"
NONCE = "noncepurposefixture0123456789ABCDEFG"
ACR = "urn:fixture:mfa"

class IdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.now = int(time.time())
        self.used = set()
        self.claims = dict(iss=ISS, sub="ext-a", aud=AUD, exp=self.now+120,
                           iat=self.now-1, auth_time=self.now-2, nonce=NONCE,
                           acr=ACR, amr=["pwd","mfa"])
        self.verifier = self.make()

    def make(self, **kwargs):
        opts = dict(issuer=ISS, audience=AUD, keys={"k1": self.key.public_key()},
                    bindings={"ext-a":SubjectBinding("tenant-a","subject-a")},
                    mfa_acr={ACR}, redeem_nonce=self.redeem, clock=lambda:self.now)
        opts.update(kwargs)
        return OIDCIdentityVerifier(**opts)

    def redeem(self, nonce):
        if nonce in self.used:
            return False
        self.used.add(nonce)
        return True

    def token(self, change=None, key=None, headers=None):
        claims = dict(self.claims)
        claims.update(change or {})
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers=headers or {"kid":"k1"})

    def verify(self, token=None, nonce=NONCE):
        return self.verifier.verify(token or self.token(), expected_nonce=nonce)

    def test_verified_mapping_and_replay(self):
        who = self.verify(self.token({"tenant":"evil","email":"fake@example.invalid"}))
        self.assertEqual((who.tenant,who.subject,who.mfa),("tenant-a","subject-a",True))
        self.assertIsNone(self.verify())

    def test_invalid_signature_and_key_id(self):
        self.assertIsNone(self.verify(self.token(key=self.foreign)))
        self.assertIsNone(self.verify(self.token(headers={"kid":"missing"})))
        self.assertFalse(self.used)

    def test_wrong_algorithm_and_embedded_key(self):
        evil = jwt.encode(self.claims,"a"*32,algorithm="HS256",headers={"kid":"k1"})
        self.assertIsNone(self.verify(evil))
        self.assertIsNone(self.verify(self.token(headers={"kid":"k1","jku":"https://example.invalid"})))
        self.assertIsNone(self.verify(self.token(headers={"kid":"k1","crit":["foo"],"foo":True})))

    def test_invalid_identity_scope(self):
        for change in ({"iss":ISS+"/"},{"aud":"other"},{"aud":[AUD,"other"]},{"azp":"other"},{"sub":"ext-b"}):
            with self.subTest(change=change):
                self.assertIsNone(self.verify(self.token(change)))
        self.assertFalse(self.used)

    def test_mfa_and_times(self):
        for change in ({"amr":["pwd"]},{"acr":"not-mfa"},{"auth_time":self.now-301},
                       {"iat":self.now+1},{"exp":self.now-1},{"exp":self.now+1000},
                       {"auth_time":self.now},{"auth_time":True},{"iat":str(self.now-1)},
                       {"nbf":self.now+10},{"amr":["mfa","mfa"]}):
            with self.subTest(change=change):
                self.assertIsNone(self.verify(self.token(change)))
        self.assertFalse(self.used)

    def test_nonce_and_redeemer_errors(self):
        self.assertIsNone(self.verify(nonce="differentnonce0123456789ABCDEFGHI"))
        self.verifier = self.make(redeem_nonce=lambda _:None)
        self.assertIsNone(self.verify())
        self.verifier = self.make(redeem_nonce=lambda _:(_ for _ in ()).throw(RuntimeError("secret")))
        self.assertIsNone(self.verify())

    def test_bad_policy(self):
        for change in ({"issuer":"http://insecure.invalid"},{"keys":{}},{"mfa_acr":set()},
                       {"keys":{"k":rsa.generate_private_key(public_exponent=65537,key_size=1024).public_key()}}):
            with self.subTest(change=list(change)):
                with self.assertRaises(ValueError):
                    self.make(**change)

    def test_wrong_or_duplicate_json_members_denied(self):
        token = self.token()
        h,_,_ = token.split(".")
        raw=json.dumps(self.claims)[:-1]+',"sub":"another"}'
        dup=base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
        signed = (h+"."+dup).encode()
        signature = self.key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        self.assertIsNone(self.verify(".".join((h,dup,sig))))
        self.assertIsNone(self.verify("invalid"))
        self.assertIsNone(self.verify("a"*17000))

    def test_noncanonical_signature_encoding_is_denied(self):
        token=self.token()
        alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        index=alphabet.index(token[-1])
        # 2048-bit RSA signature is 256 bytes: last sextet has four unused bits.
        altered=token[:-1]+alphabet[index+1]
        self.assertEqual(base64.urlsafe_b64decode(token.split(".")[-1]+"=="),
                         base64.urlsafe_b64decode(altered.split(".")[-1]+"=="))
        self.assertIsNone(self.verify(altered))
        self.assertFalse(self.used)

    def test_single_audience_array_is_supported(self):
        self.assertIsNotNone(self.verify(self.token({"aud":[AUD],"azp":AUD})))

if __name__ == "__main__":
    unittest.main()
