"""Exact shared legacy default profile compatibility on green signed source."""
import hashlib,os,subprocess,sys,unittest
from pathlib import Path
from unittest.mock import patch
from internal.runtime import provider_openai_broker_positive_review as old
from internal.runtime import provider_openai_broker_signed_mtls_review as new

class LegacyCompatibility(unittest.TestCase):
    def test_legacy_exact_source_after_normalizing_only_four_profile_selectors(self):
        src=Path(old.__file__).read_text()
        src=src.replace("self._catalog_allowed(database)","database==REVIEW_DB")
        start=src.index("    @staticmethod\n    def _catalog_allowed(database):")
        end=src.index("    def _active(self):",start)
        src=src[:start]+src[end:]
        src=src.replace("credential=self._decrypt_fixture_credential(b.tenant,records[0])","credential=VaultCipher(lambda v:b'z'*32 if v=='fixture-v1' else None,'fixture-v1').decrypt(b.tenant,EncryptedSecret(*records[0]))")
        src=src.replace("    def _response_prerequisite_pin(self):\n        return RESPONSE_PREREQ_DIGEST\n\n    def _metadata_pinset(self):\n        return _PINS\n\n","")
        src=src.replace("self._response_prerequisite_pin()","RESPONSE_PREREQ_DIGEST").replace("self._metadata_pinset()","_PINS")
        b=src.encode();self.assertEqual(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"b403ffb01774f914f3582c31badaeb8e22bd6848")
    def test_legacy_exact_db_and_dsn_no_signed_or_external_endpoint(self):
        a={"host":"127.0.0.1","port":"55432","dbname":"smarton_w07_service","user":old.ROLE,"password":"fictional-meta"}
        b={**a,"user":old.CANONICAL_ROLE,"password":"fictional-attempt"}
        self.assertEqual(old.validate_review_dsns(a,b),(a,b))
        for changes in ({"port":"5432"},{"dbname":"smarton"},{"host":"api.openai.com"}):
            with self.assertRaises(old.Blocked):old.validate_review_dsns({**a,**changes},b)
    def test_old_profile_exact_response_and_metadata_defaults(self):
        old_obj=object.__new__(old.CanonicalAdmissionReview)
        new_obj=object.__new__(new.SignedCatalogAdmission)
        self.assertEqual(old_obj._response_prerequisite_pin(),"043c4973acecee7be4ab77d799cefd0a101e667bd1070d830bc5b62aae7cac32")
        self.assertEqual(old_obj._metadata_pinset(),old._PINS)
        self.assertEqual(new_obj._response_prerequisite_pin(),"0c07cf9aa5e217253769a8948ea3995f6d681cb798bf163b06b17720c559d70c")
        old_meta={x[0]:x[1:] for x in old_obj._metadata_pinset()};new_meta={x[0]:x[1:] for x in new_obj._metadata_pinset()}
        self.assertEqual(set(old_meta),set(new_meta));diff=[x for x in old_meta if old_meta[x]!=new_meta[x]]
        self.assertEqual(diff,["snapshot_v1.broker_metadata_prerequisites()"])
        self.assertEqual(new_meta[diff[0]][0],"f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7")
    def test_actual_legacy_cli_default_off(self):
        p=subprocess.run([sys.executable,"-B","-m","internal.runtime.provider_openai_broker_positive_review"],env={"PATH":os.environ.get("PATH","")},capture_output=True,timeout=10)
        self.assertEqual((p.returncode,p.stdout,p.stderr),(78,b"OpenAI provider broker: HOLD (canonical admission unavailable)\n",b""))
if __name__=="__main__":unittest.main()
