"""Synthetic in-memory source tests only; no PG, secrets or host writes."""
import unittest,base64
from dataclasses import replace
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_role_transition as m
from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import AuthOnlyProjection

def projection():
    return AuthOnlyProjection("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64,"10.1.2.3","sha256:"+"1"*64,(),"1"*64,"2"*64,"3"*64,b"hba",b"ca",b"crl",100,"4"*64,"5"*64)
def fake_verifiers(offset):
    b64=lambda v:base64.b64encode(v).decode("ascii")
    return {r:"SCRAM-SHA-256$4096:"+b64(bytes([i+offset])*16)+"$"+b64(bytes([i+offset])*32)+":"+b64(bytes([i+offset+10])*32) for i,r in enumerate(m.ROLES)}
def baseline(p,values):
    return m.RoleCredentialBaseline(m._scope(p),"6"*64,p.catalogue_sha,"7"*64,m._exact_verifier_hashes(values),19,0)
class Cases(unittest.TestCase):
    def test_four_role_exact_sealed_and_tamper(self):
        p=projection();old=fake_verifiers(1);b=baseline(p,old);key=b"x"*32
        sealed=m.seal_synthetic_fixture(p,b,old_verifiers=old,key=key,nonce=b"n"*12)
        self.assertTrue(m.verify_sealed_synthetic_fixture(p,b,sealed,key=key))
        self.assertTrue(all(v.encode("ascii") not in sealed.ciphertext for v in old.values()))
        for s,k in ((replace(sealed,ciphertext=sealed.ciphertext[:-1]+bytes([sealed.ciphertext[-1]^1])),key),(sealed,b"y"*32),(replace(sealed,execution_authorized=True),key)):
            with self.assertRaises(ValueError):m.verify_sealed_synthetic_fixture(p,b,s,key=k)
        for bad in ({**old,"requester":"fake"},{**old,m.ROLES[0]:"md5bad"}):
            with self.assertRaises(ValueError):m.seal_synthetic_fixture(p,b,old_verifiers=bad,key=key,nonce=b"m"*12)
    def test_exact_restoration_and_non_target_drift(self):
        p=projection();old=baseline(p,fake_verifiers(1));fresh=baseline(p,fake_verifiers(8));h=fresh.target_verifier_hashes
        self.assertTrue(m.verify_transition(p,old,fresh,fresh_target_hashes=h,restored=False))
        self.assertTrue(m.verify_transition(p,old,old,fresh_target_hashes=h,restored=True))
        for bad in (fresh,replace(old,password_count=18),replace(old,network_clients=1),replace(old,other_verifiers_sha="8"*64),replace(old,role_flags_sha="9"*64),replace(old,catalogue_sha="9"*64),replace(old,execution_authorized=True)):
            with self.assertRaises(ValueError):m.verify_transition(p,old,bad,fresh_target_hashes=h,restored=True)
        with self.assertRaises(ValueError):m.verify_transition(p,old,old,fresh_target_hashes=old.target_verifier_hashes,restored=True)
        swapped=tuple((r,old.target_verifier_hashes[(i+1)%4][1]) for i,r in enumerate(m.ROLES))
        duplicate=tuple((r,h[0][1]) for r in m.ROLES)
        for invalid in (swapped,duplicate):
            with self.assertRaises(ValueError):m.verify_transition(p,old,replace(fresh,target_verifier_hashes=invalid),fresh_target_hashes=invalid,restored=False)
    def test_preseed_generated_exact_four_and_hash_only_custody(self):
        from unittest.mock import patch
        import base64
        # Fresh synthetic material only; no existing passwords/verifiers.
        with patch.object(m.secrets,"token_urlsafe",side_effect=[chr(65+i)*64 for i in range(4)]),patch.object(m.secrets,"token_bytes",side_effect=[bytes([i+1])*16 for i in range(4)]+[b"k"*32,b"n"*12]):
            setup,custody,key=m.prepare_synthetic_preseed_fixture(scratch_token="123456abcdef")
        self.assertEqual(tuple(r[0] for r in setup.roles),m.ROLES)
        self.assertEqual(len({r[1] for r in setup.roles}),4)
        generated={r:v for r,p,v in setup.roles}
        # Independently recompute each synthetic verifier's stored key.
        import hashlib,hmac
        for role,password,verifier in setup.roles:
            _,params,keys=verifier.split('
        self.assertEqual(m._exact_verifier_hashes(generated),custody.verifier_hashes)
        self.assertTrue(m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=custody.verifier_hashes))
        self.assertTrue(all(p.encode("ascii") not in custody.ciphertext and v.encode("ascii") not in custody.ciphertext for r,p,v in setup.roles))
        for bad in (replace(custody,scratch_token="abcdef123456"),replace(custody,ciphertext=custody.ciphertext[:-1]+bytes([custody.ciphertext[-1]^1])),replace(custody,execution_authorized=True)):
            with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=bad,key=key,actual_target_hashes=custody.verifier_hashes)
        with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=tuple((r,"a"*64) for r in m.ROLES))
        with self.assertRaises(ValueError):m.seed_original_synthetic_auth_roles(work_fd=None,lock_fd=None)
    def test_actual_paths_hold(self):
        with self.assertRaises(ValueError):m.install_fresh_auth_role_credentials(work_fd=None,lock_fd=None,approval_fd=None,signature_fd=None,public_fd=None)
        with self.assertRaises(ValueError):m.restore_fresh_auth_role_credentials(work_fd=None,lock_fd=None)
if __name__=="__main__":unittest.main()
);iterations,salt=params.split(':');stored,server=keys.split(':')
            salted=hashlib.pbkdf2_hmac('sha256',password.encode('ascii'),base64.b64decode(salt),int(iterations))
            self.assertEqual(base64.b64decode(stored),hashlib.sha256(hmac.digest(salted,b'Client Key','sha256')).digest())
            self.assertEqual(base64.b64decode(server),hmac.digest(salted,b'Server Key','sha256'))
        self.assertEqual(m._exact_verifier_hashes(generated),custody.verifier_hashes)
        self.assertTrue(m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=custody.verifier_hashes))
        self.assertTrue(all(p.encode("ascii") not in custody.ciphertext and v.encode("ascii") not in custody.ciphertext for r,p,v in setup.roles))
        for bad in (replace(custody,scratch_token="abcdef123456"),replace(custody,ciphertext=custody.ciphertext[:-1]+bytes([custody.ciphertext[-1]^1])),replace(custody,execution_authorized=True)):
            with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=bad,key=key,actual_target_hashes=custody.verifier_hashes)
        with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=tuple((r,"a"*64) for r in m.ROLES))
        with self.assertRaises(ValueError):m.seed_original_synthetic_auth_roles(work_fd=None,lock_fd=None)
    def test_actual_paths_hold(self):
        with self.assertRaises(ValueError):m.install_fresh_auth_role_credentials(work_fd=None,lock_fd=None,approval_fd=None,signature_fd=None,public_fd=None)
        with self.assertRaises(ValueError):m.restore_fresh_auth_role_credentials(work_fd=None,lock_fd=None)
if __name__=="__main__":unittest.main()
