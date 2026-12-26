"""Offline generated signature tests for EMPTY-only protected host, no SQL."""
import os,tempfile,unittest
from dataclasses import replace,asdict
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_visibility_host import (
 EMPTY_PURPOSE,OPERATOR_POLICY_PURPOSE,SIG_DOMAIN,REVIEWED_EMPTY_HOST_PINS,
 ARCHIVE_COMMIT,ARCHIVE_TREE,PLAN_SHA,POLICY_MAP_SHA,EmptyScratchWitness,canonical,digest,
 verify_empty_signature_contract,protected_empty_candidate,
)
from tests.deploy.current115_product_test_visibility_overlay import visibility_install_proposal,visibility_retirement_proposal
NOW=1700000000
class VisibilityEmptyHostTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.w=EmptyScratchWitness("smarton-prospective115-aabbccddeeff","a"*64,"sha256:"+"b"*64,
            "smarton-prospective115-aabbccddeeff_prospective115-business-data","smarton-prospective115-aabbccddeeff_prospective115-local-peer",
            "12345678901234567890","c"*64,PLAN_SHA,ARCHIVE_COMMIT,ARCHIVE_TREE,"d"*64,"e"*64,POLICY_MAP_SHA,
            digest(visibility_install_proposal().encode()),digest(visibility_retirement_proposal().encode()))
        scratch=asdict(self.w)
        self.p=dict(purpose=OPERATOR_POLICY_PURPOSE,scratch_sha=digest(canonical(scratch)),policy_map_sha=POLICY_MAP_SHA,
            install_sha=self.w.install_sha,retire_sha=self.w.retire_sha,operator_actor="synthetic-empty-operator",
            operator_max_until=NOW+50,signing_public_sha=digest(self.public))
        self.a=dict(purpose=EMPTY_PURPOSE,scratch=scratch,scratch_sha=self.p["scratch_sha"],policy_map_sha=POLICY_MAP_SHA,
            install_sha=self.w.install_sha,retire_sha=self.w.retire_sha,operator_actor=self.p["operator_actor"],operator_until=NOW+30,
            empty_only=True,visibility_authorized=False,scope_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def candidate(self,p=None,a=None,**changes):
        p=canonical(self.p if p is None else p);a=canonical(self.a if a is None else a)
        kw=dict(policy_raw=p,expected_policy_sha=digest(p),approval_raw=a,expected_approval_sha=digest(a),
            public=self.public,expected_public_sha=digest(self.public),signature=self.key.sign(SIG_DOMAIN+a),observed=self.w,now=NOW)
        kw.update(changes);return verify_empty_signature_contract(**kw)
    def test_exact_empty_signature_never_visibility(self):
        result=self.candidate()
        self.assertFalse(result.visibility_authorized);self.assertFalse(result.scope_authorized)
        self.assertFalse(result.receipt_authorized);self.assertFalse(result.execution_authorized)
        self.assertEqual(REVIEWED_EMPTY_HOST_PINS,())
    def test_wrong_target_catalog_policy_flags_and_expired_denied(self):
        for a in (dict(self.a,visibility_authorized=True),dict(self.a,scope_authorized=True),dict(self.a,empty_only=False),
                  dict(self.a,operator_until=NOW),dict(self.a,policy_map_sha="f"*64),dict(self.a,install_sha="0"*64)):
            with self.assertRaises(ValueError):self.candidate(a=a)
        for w in (replace(self.w,container_id="0"*64),replace(self.w,historical_catalog_sha="0"*64),replace(self.w,cluster_identifier="99999999999999999999")):
            with self.assertRaises(ValueError):self.candidate(observed=w)
        with self.assertRaises(ValueError):self.candidate(signature=b"x"*64)
    @unittest.skipUnless(os.geteuid()==0,"protected root FD test")
    def test_protected_readonly_exact_fds(self):
        p=canonical(self.p);a=canonical(self.a);sig=self.key.sign(SIG_DOMAIN+a)
        with tempfile.TemporaryDirectory() as d:
            files=[Path(d)/x for x in ("policy","approval","signature","public")]
            for file,data in zip(files,(p,a,sig,self.public)):file.write_bytes(data);file.chmod(0o400)
            fds=[os.open(file,os.O_RDONLY|os.O_NOFOLLOW) for file in files]
            try:
                kw=dict(policy_fd=fds[0],approval_fd=fds[1],signature_fd=fds[2],public_fd=fds[3],
                    expected_policy_sha=digest(p),expected_approval_sha=digest(a),expected_public_sha=digest(self.public),observed=self.w,now=NOW)
                self.assertFalse(protected_empty_candidate(**kw).visibility_authorized)
                files[0].chmod(0o600)
                with self.assertRaises(ValueError):protected_empty_candidate(**kw)
            finally:
                for fd in fds:os.close(fd)
