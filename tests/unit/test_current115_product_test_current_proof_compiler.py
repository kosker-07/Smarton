"""Source-only exact archive clone compiler checks, no SQL execution."""
import os,unittest
from pathlib import Path
from tests.deploy.current115_product_test_current_proof_compiler import compile_current_proof,S
from tests.unit.test_current115_product_stepup_sql_structure import lex
class ProductTestCurrentProofCompilerTests(unittest.TestCase):
    def test_exact_archive_and_all_transitive_scope_guards(self):
        source=compile_current_proof(Path(os.environ["SMARTON_EXACT_115_ARCHIVE_REVIEW_SOURCE"]))
        parts,bodies=lex(source)
        for body in bodies:lex(body,allow_dollar=False)
        self.assertEqual(parts[0],"BEGIN");self.assertEqual(parts[-1],"COMMIT")
        self.assertEqual(parts.count("BEGIN"),1);self.assertEqual(parts.count("COMMIT"),1)
        self.assertIn("SELECT false $f$",source)
        self.assertNotIn("SET SESSION AUTHORIZATION",source)
        self.assertNotIn("set_config('smarton.attempt_worker'",source)
        self.assertNotIn("set_config('smarton.tenant'",source)
        self.assertIn(S+".proof_sources_current(",source)
        self.assertIn(S+".proof_openai_config(",source)
        self.assertIn(S+".proof_runtime_current(",source)
        self.assertIn("snapshot_v1.manifest_a01_runtime_pins()",source)
        self.assertIn("snapshot_v1.manifest_a01_runtime_seams()",source)
        self.assertIn("snapshot_v1.recovery_is_open()",source)
        self.assertIn("encode(sha256(v.content)",source)
        self.assertIn("a.consent_until<=n",source)
        self.assertIn("snapshot_v1.role_job_provider('A01',t,s,j,g)",source)
        self.assertIn("managed_openai_review_config_revoked",source)
        self.assertIn("FOR SHARE NOWAIT",source)
        self.assertIn("FOR SHARE OF m,u,n,prepared,q,a,g,p,l,observed,h,b,rv,ob,cb NOWAIT",source)
        self.assertIn("expected->x.key IS DISTINCT FROM x.value",source)
        self.assertIn("snapshot_v1.production_usage_receipt",source)
        self.assertNotIn("GRANT EXECUTE",source)
        self.assertNotIn("CREATE POLICY",source)
