import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from internal.vault.higgsfield_credentials import (
    HiggsfieldCredential, MediaCredentialRecord, MediaCredentialScope,
    MediaCredentialUnavailable, PrivateMediaCredentialStore,
    open_credential, read_root_credential_fd, seal_credential, status_without_provider,
)


class MediaCredentialTest(unittest.TestCase):
    def setUp(self):
        self.scope = MediaCredentialScope("fictional-tenant", "fixture-media-owner",
                                          "development", 1)
        self.secret = HiggsfieldCredential("fixture-id", "fixture-secret-do-not-use")
        self.key = bytes(range(32))
        self.ring = lambda v: self.key if v == "media-v1" else None
        self.record = seal_credential(self.scope, self.secret, key_version="media-v1",
                                      media_keyring=self.ring)

    def open(self, record=None, scope=None, authority=lambda _: True, ring=None):
        return open_credential(record or self.record, expected=scope or self.scope,
                               media_keyring=ring or self.ring, current_authority=authority)

    def test_exact_header_and_redacted_representations(self):
        self.assertEqual(self.open().authorization_header(),
                         "Key fixture-id:fixture-secret-do-not-use")
        for obj in (self.secret, self.record, self.scope):
            self.assertNotIn("fixture-secret", repr(obj))
            self.assertNotIn("fixture-id", repr(obj))

    def test_ciphertext_has_no_secret_and_generation_uses_fresh_nonce(self):
        raw = self.record.encode()
        self.assertNotIn(b"fixture-secret", raw)
        self.assertNotIn(b"fixture-id", raw)
        second = seal_credential(self.scope, self.secret, key_version="media-v1",
                                 media_keyring=self.ring)
        self.assertNotEqual(second.nonce, self.record.nonce)
        self.assertNotEqual(second.ciphertext, self.record.ciphertext)
        self.assertEqual(MediaCredentialRecord.decode(raw), self.record)

    def test_tenant_subject_environment_generation_scope_denied(self):
        for change in ({"tenant":"foreign"}, {"subject":"other"},
                       {"environment":"production"}, {"generation":2}):
            target = replace(self.scope, **change)
            with self.assertRaises(MediaCredentialUnavailable):
                self.open(scope=target)
            with self.assertRaises(MediaCredentialUnavailable):
                self.open(record=replace(self.record, scope=target), scope=target)

    def test_revoked_or_missing_independent_authority_denied_before_key_lookup(self):
        hits = []
        def ring(version):
            hits.append(version)
            return self.key
        for decision in (False, None, 1, "true", {}):
            with self.assertRaises(MediaCredentialUnavailable):
                self.open(authority=lambda _:decision, ring=ring)
        self.assertEqual(hits, [])

    def test_wrong_key_cipher_nonce_provider_duplicate_or_noncanonical_denied(self):
        with self.assertRaises(MediaCredentialUnavailable):
            self.open(ring=lambda _:b"x"*32)
        for record in (replace(self.record, ciphertext=self.record.ciphertext[:-1]+
                               bytes([self.record.ciphertext[-1]^1])),
                       replace(self.record, nonce=b"x"*12)):
            with self.assertRaises(MediaCredentialUnavailable):
                self.open(record)
        content = json.loads(self.record.encode())
        content["provider"]="openai"
        for raw in (json.dumps(content).encode("ascii"), self.record.encode()+b"\n",
                    b'{"domain":"a","domain":"b"}', b"[]"):
            with self.assertRaises(MediaCredentialUnavailable):
                MediaCredentialRecord.decode(raw)

    def test_header_injection_and_malformed_scope_denied(self):
        for key,secret in (("", "x"), ("a:b","x"), ("id","a:b"),
                           ("id","a\r\nInjected:yes"), ("a b","x"), ("id","ü"), ("id","a.b")):
            with self.assertRaises(MediaCredentialUnavailable):
                HiggsfieldCredential(key,secret)
        for generation in (True,0,-1,2**53):
            with self.assertRaises(MediaCredentialUnavailable):
                replace(self.scope,generation=generation)

    def test_redacted_status_is_never_funded_or_generation_authorized(self):
        self.assertEqual(status_without_provider(None,self.scope)["connectionStatus"],"NOT_CONFIGURED")
        configured=status_without_provider(self.record,self.scope)
        self.assertEqual(configured, {"provider":"higgsfield","credentialStored":True,
            "connectionStatus":"CREDENTIAL_STORED_NOT_VERIFIED",
            "fundsVerified":False,"generationAuthorized":False})
        self.assertFalse(status_without_provider(self.record,replace(self.scope,tenant="foreign"))["credentialStored"])

    @unittest.skipUnless(os.geteuid()==0, "root-only private file profile")
    def test_root_only_fd_ingress_immutable_encrypted_store_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            os.chmod(path,0o700)
            source=path/"separate-input"
            source.write_text('{"key_id":"fixture-id","secret":"fixture-secret-do-not-use"}',encoding="ascii")
            os.chmod(source,0o400)
            fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                credential=read_root_credential_fd(fd)
                self.assertEqual(credential.authorization_header(),self.secret.authorization_header())
            finally:
                os.close(fd)
            os.chmod(source,0o644)
            fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                with self.assertRaises(MediaCredentialUnavailable): read_root_credential_fd(fd)
            finally:
                os.close(fd)
            source.unlink()
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                with PrivateMediaCredentialStore(fd) as store:
                    store.enroll(self.record)
                    self.assertEqual(store.read_ciphertext(self.scope),self.record)
                    self.assertEqual(self.open(store.read_ciphertext(self.scope)).authorization_header(),
                                     self.secret.authorization_header())
                    with self.assertRaises(MediaCredentialUnavailable): store.enroll(self.record)
                    with self.assertRaises(MediaCredentialUnavailable):
                        store.read_ciphertext(replace(self.scope,tenant="other"))
                    newer=replace(self.scope,generation=2)
                    encrypted=seal_credential(newer,HiggsfieldCredential("fixture-id2","fixture-secret2"),
                         key_version="media-v1",media_keyring=self.ring)
                    store.enroll(encrypted)
                    self.assertEqual(store.read_ciphertext(newer),encrypted)
                    self.assertEqual(store.read_ciphertext(self.scope),self.record)
                    files=list(path.iterdir())
                    self.assertEqual(len(files),2)
                    for file in files:
                        self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
                        self.assertNotIn(b"fixture-secret",file.read_bytes())
                    # Replace exact immutable record with a symlink (disposable adversarial filesystem).
                    name=store._name(newer)
                    (path/name).unlink()
                    (path/name).symlink_to(files[0].name if files[0].name!=name else files[1].name)
                    with self.assertRaises(MediaCredentialUnavailable): store.read_ciphertext(newer)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
