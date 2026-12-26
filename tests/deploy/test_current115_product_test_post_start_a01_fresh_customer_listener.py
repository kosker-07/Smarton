"""Pure loader scope and failure boundaries; no actual host, credentials or listener."""
import unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_listener as m
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

class Case(unittest.TestCase):
    def fixture(self):
        material=dict(purpose=m.PURPOSE,binding_sha="a"*64,phase1_commitment="b"*64,old_identity_approval_sha="c"*64,old_native_policy_sha="d"*64,old_public_until=200,historical_capture_time=10,fresh_identity_approval_sha="e"*64,fresh_native_policy_sha="f"*64,expires_at=150,files={p:"1"*64 for p in m.FILES})
        raw=m.canonical(material);key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        scope={k:"2"*64 for k in m.HOST_FIELDS}
        scope.update(purpose=m.HOST_PURPOSE,binding_sha=material["binding_sha"],phase1_commitment=material["phase1_commitment"],fresh_identity_sha=material["fresh_identity_approval_sha"],native_policy_sha=material["fresh_native_policy_sha"],expires_at=150,original_deadline_us=180000000,root_public_sha=m.digest(public),app_material_sha=m.digest(raw),fixture_only=True,auth_only=True)
        for k in ("execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized"):scope[k]=False
        return material,raw,scope,key,public
    def verify(self,raw,scope,key,public,now=100):
        data=m.canonical(scope)
        return m.verify_app_scope(data,key.sign(m.HOST_DOMAIN+data),public,expected_scope_sha=m.digest(data),expected_public_sha=m.digest(public),manifest_raw=raw,now=now)
    def test_exact_signed_complementary_manifest(self):
        material,raw,scope,key,public=self.fixture()
        self.assertEqual(self.verify(raw,scope,key,public),(scope,material))
        for changed in (dict(scope,requester_authorized=True),dict(scope,app_material_sha="3"*64),dict(scope,material_sha=scope["app_material_sha"]),dict(scope,expires_at=201)):
            with self.assertRaises(ValueError):self.verify(raw,changed,key,public)
        changed=dict(material,files=dict(material["files"],unexpected="4"*64))
        with self.assertRaises(ValueError):m.verify_material_manifest(m.canonical(changed),expected_sha=m.digest(m.canonical(changed)))
    def test_hard_hold_before_loader_listener_and_witness_io(self):
        with patch.object(m,"_mount") as mount,patch.object(m,"_directory") as directory:
            with self.assertRaises(Exception):m.load_protected_auth_only(scope_sha=None,public_sha=None)
            with self.assertRaises(Exception):m.serve_private(scope_sha=None,public_sha=None)
            with self.assertRaises(Exception):m.publish_callback(None)
            mount.assert_not_called();directory.assert_not_called()
    def test_material_snapshot_fixed_full_inventory(self):
        initial=Mock();initial.st_dev=1
        identities={k:(k,) for k in sorted(m.FILES|m.SCOPE_FILES|{m.MANIFEST})}
        with patch.object(m,"_identity",side_effect=lambda _:(1,)),patch.object(m.os,"fstat",return_value=initial),patch.object(m.Path,"lstat",return_value=initial),patch.object(m,"_inventory",return_value=identities) as inv:
            old=m._snapshot(4,initial)
            inv.assert_called_once_with(4,m.FILES|m.SCOPE_FILES|{m.MANIFEST})
            inv.return_value={**identities,"customer-ui-cert.pem":("replacement",)}
            self.assertNotEqual(m._snapshot(4,initial),old)
    def test_accepted_peer_handshake_bounded_and_closed_on_expiry(self):
        server=object.__new__(m._BoundedTLSHTTPServer);server._context=Mock();server._until=108
        raw,peer=Mock(),Mock();server._context.wrap_socket.return_value=peer
        with patch.object(m.HTTPServer,"get_request",return_value=(raw,("peer",1))),patch.object(m.time,"time",side_effect=(101,102,103)):
            self.assertEqual(server.get_request(),(peer,("peer",1)))
        raw.settimeout.assert_called_once_with(7)
        server._context.wrap_socket.assert_called_once_with(raw,server_side=True,do_handshake_on_connect=False)
        peer.do_handshake.assert_called_once_with()
        self.assertEqual([x.args[0] for x in peer.settimeout.call_args_list],[6,5])
        raw.reset_mock();peer.reset_mock();server._context.reset_mock()
        with patch.object(m.HTTPServer,"get_request",return_value=(raw,("peer",1))),patch.object(m.time,"time",side_effect=(106,107,108)):
            with self.assertRaises(TimeoutError):server.get_request()
        raw.close.assert_called_once_with();peer.close.assert_called_once_with()
    def test_expired_peer_never_wrapped(self):
        server=object.__new__(m._BoundedTLSHTTPServer);server._context=Mock();server._until=100;raw=Mock()
        with patch.object(m.HTTPServer,"get_request",return_value=(raw,("peer",1))),patch.object(m.time,"time",return_value=100):
            with self.assertRaises(TimeoutError):server.get_request()
        server._context.wrap_socket.assert_not_called();raw.close.assert_called_once_with()
if __name__=="__main__":unittest.main()
