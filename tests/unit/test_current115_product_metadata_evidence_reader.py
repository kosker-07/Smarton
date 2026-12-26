"""Pure proposed product reader contract. No actual DB, identity, or receipt."""
import unittest
from hashlib import sha256
from internal.contracts.service import Context
from internal.skills.role_execution import ExecutionKey
from internal.runtime.current115_product_metadata_intent import FIELDS
from internal.runtime.current115_product_metadata_evidence_reader import (
    FIELD_PROVENANCE,MISSING_DEPENDENCIES,bind_existing_server_scope,ProductCanonicalEvidenceReader,
)

K="a"*48
JOB=sha256(("customer-strategy-stage-1|"+K+"|A01").encode("ascii")).hexdigest()[:48]
def scope():
    return bind_existing_server_scope(Context("tenant-a","customer-a",True,True),K,
        ExecutionKey("tenant-a","customer-a",JOB,"worker-a",1))

class ProductEvidenceReaderContractTests(unittest.TestCase):
    def test_provenance_complete_and_missing_identity_explicit(self):
        self.assertEqual(set(FIELD_PROVENANCE),FIELDS)
        for field in ("product_environment_sha","product_identity_policy_sha","fixture_only",
                      "proposed_metadata_reviewer_actor","requested_review_until"):
            self.assertTrue(FIELD_PROVENANCE[field].startswith("MISSING:"))
        with self.assertRaises(TypeError):FIELD_PROVENANCE["request_key"]="untrusted"

    def test_server_scope_only_exact_existing_join_key(self):
        c=Context("tenant-a","customer-a",True,True)
        for context,k,key in (
            ({"tenant":"tenant-a","subject":"customer-a"},K,ExecutionKey("tenant-a","customer-a",JOB,"worker-a",1)),
            (Context("tenant-a","customer-a",False,True),K,ExecutionKey("tenant-a","customer-a",JOB,"worker-a",1)),
            (Context("tenant-a","customer-a",True,False),K,ExecutionKey("tenant-a","customer-a",JOB,"worker-a",1)),
            (c,K,ExecutionKey("tenant-b","customer-a",JOB,"worker-a",1)),
            (c,K,ExecutionKey("tenant-a","customer-b",JOB,"worker-a",1)),
            (c,"b"*48,ExecutionKey("tenant-a","customer-a",JOB,"worker-a",1)),
            (c,K,ExecutionKey("tenant-a","customer-a","b"*48,"worker-a",1)),
            (c,K,ExecutionKey("tenant-a","customer-a",JOB,"worker-a",2)),
            (c,K,ExecutionKey("tenant-a","customer-a",JOB,"customer-a",1)),
        ):
            with self.assertRaises(ValueError):bind_existing_server_scope(context,k,key)
        self.assertEqual(scope().execution_key.job_id,JOB)

    def test_closed_entry_no_caller_scope_or_data(self):
        for enabled,state in ((False,"HOLD_DISABLED"),(True,"HOLD_PRODUCT_CANONICAL_READER_NOT_REVIEWED")):
            reader=ProductCanonicalEvidenceReader(scope(),enabled=enabled)
            result=reader.read_current()
            self.assertEqual(result.state,state)
            self.assertIsNone(result.observation)
            self.assertFalse(result.execution_authorized)
            self.assertEqual(result.missing_dependencies,MISSING_DEPENDENCIES)
            with self.assertRaises(TypeError):reader.read_current(request_key=K)
        with self.assertRaises(TypeError):ProductCanonicalEvidenceReader(scope(),connections=lambda:None)
