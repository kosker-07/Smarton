"""Negative-only GM reviewer entry; no synthetic claim, source or strategy acceptance."""
import unittest
from internal.runtime.provider_openai_managed_gm_response_review import review_managed_gm_response
from internal.skills.openai_transport import DispatchPermit

class NoAuthority(unittest.TestCase):
    def test_missing_original_authority(self):
        with self.assertRaisesRegex(ValueError,'response review unavailable'):
            review_managed_gm_response(None,None,None,None,b'{}',
                expected_configuration_sha256='a'*64,expected_payload_sha256='b'*64)
    def test_permit_metadata_not_authority(self):
        permit=DispatchPermit('a'*64,'b'*64,'gpt-fixture','fixture-ref','c'*64,1,1,1,1,1)
        with self.assertRaisesRegex(ValueError,'response review unavailable'):
            review_managed_gm_response(None,None,None,permit,b'{"status":"completed"}',
                expected_configuration_sha256='c'*64,expected_payload_sha256='b'*64)
if __name__=='__main__':unittest.main()
