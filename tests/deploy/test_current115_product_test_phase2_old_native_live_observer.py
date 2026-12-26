"""Source-only historical public observer tests; no actual keys/TLS/DB/runtime."""
import inspect,unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_old_native_live_observer as old
from internal.runtime.current115_product_test_native_identity import canonical

class Cases(unittest.TestCase):
    def setUp(self):
        self.a=dict(identity_db_cluster="12345678901234567890",realm_sha="1"*64,db_ca_sha="2"*64,issuer_cert_sha="3"*64,issuer_ca_sha="4"*64,
            expires_at=1400,issuer_ui_ip="172.30.1.10")
        raw=canonical(self.a);self.approval=old.NativePrecursorApproval(raw,old.digest(raw))
        self.approved=b"synthetic-public-metadata"
        self.history=NS(public_map_sha=old.digest(self.approved),dual_policy_sha="5"*64,public_spki=(("kid","6"*64),))
        self.doc=dict(issuer=old.ISSUER,authorization_endpoint=old.ISSUER+"/protocol/openid-connect/auth",
            token_endpoint=old.ISSUER+"/protocol/openid-connect/token",jwks_uri=old.ISSUER+"/protocol/openid-connect/certs")
    def test_public_projection_no_realm_read_and_hard_gate(self):
        expect="\n".join((old.PRECURSOR_PURPOSE,self.approval.digest,self.a["identity_db_cluster"],self.a["realm_sha"],self.a["db_ca_sha"],
            self.a["issuer_cert_sha"],self.a["issuer_ca_sha"],str(self.a["expires_at"]),"test-only"))+"\n"
        self.assertEqual(old._public_projection(self.approval),expect.encode("ascii"))
        with self.assertRaises(Exception):old._public_projection(old.NativePrecursorApproval(self.approval.raw,"0"*64))
        for fn,args in ((old.gate,()),(old.require_old_secret_material_equality,()),(old.observe_old_native_live,(None,None))):
            with self.assertRaises(Exception):fn(*args)
        src=inspect.getsource(old.observe_old_native_live)
        for forbidden in ('root/"realm.json"','root/"active-realm.json"','root/"pki/issuer/server.key"','root/"issuer/identity-db-password"','reviewer-plan.json'):
            self.assertNotIn(forbidden,src)
        self.assertIn("old.work_inode",src);self.assertEqual(src.count("release._old_native("),2)
        self.assertIn("config()==first_config",src);self.assertIn("read_policy(policy_path,policy_read_sha)==(policy,root)",src)
    def test_public_live_jwks_mock_exact_historical_policy_and_pinned_endpoint(self):
        def run(doc,spki,history=None):
            hist=self.history if history is None else history
            with patch.object(old,"_public_issuer_cert"),patch.object(old.native,"_tls_leaf") as tls,\
                patch.object(old,"issuer_doc",side_effect=[doc,{"keys":[]}]) as endpoint,\
                patch.object(old.native,"exact_approved_jwks",return_value=((),spki)) as jwks:
                result=old._public_live_keys({},None,self.approval,self.approved,hist,b"ca",b"leaf")
                self.assertEqual(tls.call_count,2)
                self.assertEqual([call.args[2] for call in endpoint.call_args_list],["/.well-known/openid-configuration","/protocol/openid-connect/certs"])
                jwks.assert_called_once_with(self.approval,self.approved,{"keys":[]},hist.dual_policy_sha)
                return result
        self.assertEqual(run(self.doc,self.history.public_spki),self.history.public_spki)
        for field in self.doc:
            with self.subTest(field=field):
                with self.assertRaises(Exception):run(self.doc|{field:"https://wrong.invalid"},self.history.public_spki)
        with self.assertRaises(Exception):run(self.doc,(("kid","7"*64),))
        with self.assertRaises(Exception):run(self.doc,self.history.public_spki,NS(public_map_sha="0"*64))
if __name__=="__main__":unittest.main(verbosity=2)
