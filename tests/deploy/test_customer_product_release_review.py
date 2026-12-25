"""Exact static release-plan check. No service connection and no real secret."""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from deploy.smarton.customer_product_release_review import (
    HOLD, PINS, REVIEW_NAME, ReviewRejected, expected_manifest, load_manifest,
    validate_review,
)

ROOT=Path(__file__).resolve().parents[2]
# Explicit isolated source fixture is useful when validating a source-only
# patch against individually fetched exact review files without a checkout.
SOURCE=Path(os.environ.get("SMARTON_PRODUCT_REVIEW_TEST_ROOT",str(ROOT))).absolute()
MANIFEST=ROOT/"deploy"/"smarton"/REVIEW_NAME

class CustomerReleaseReviewTests(unittest.TestCase):
    def setUp(self):
        self.doc=load_manifest(MANIFEST)

    def denied(self, mutate):
        plan=deepcopy(self.doc)
        mutate(plan)
        with self.assertRaises(ReviewRejected):
            validate_review(plan,SOURCE)

    def service(self, doc, name):
        return doc["services"]["smarton-customer-"+name]

    def test_actual_exact_critical_source_pins_and_plan(self):
        self.assertEqual(validate_review(self.doc,SOURCE),{
            "reviewValid":True,"criticalSourcePins":30,"services":6,
            "runtimeEvidenceVerified":False,"activationAuthorized":False,"productionReady":False,
        })
        self.assertEqual(self.doc,expected_manifest())

    def test_activation_is_not_authorized(self):
        self.denied(lambda doc:doc.update(activationAuthorized=True))

    def test_liveness_is_not_readiness(self):
        self.denied(lambda doc:doc.update(productionReady=True))

    def test_review_flag_is_not_numeric(self):
        self.denied(lambda doc:doc.update(reviewOnly=1))

    def test_no_missing_or_extra_service(self):
        for label in ("app","db","key-enrollment","idp","idp-db","idp-edge"):
            with self.subTest(service=label):
                self.denied(lambda doc:doc["services"].pop("smarton-customer-"+label))
        self.denied(lambda doc:doc["services"].update(owner={"replicas":1}))

    def test_no_owner_customer_or_identity_volume_reuse(self):
        self.denied(lambda doc:doc.update(ownerServiceReuse=True))
        self.denied(lambda doc:doc.update(ownerDatabaseReuse=True))
        self.denied(lambda doc:self.service(doc,"db")["distinctPersistentVolume"].update(ownerDatabaseReuse=True))
        self.denied(lambda doc:self.service(doc,"db")["distinctPersistentVolume"].update(identityDatabaseReuse=True))
        self.denied(lambda doc:self.service(doc,"idp-db")["distinctPersistentVolume"].update(customerDatabaseReuse=True))

    def test_private_services_cannot_be_public(self):
        for label in ("db","key-enrollment","idp","idp-db"):
            with self.subTest(service=label):
                self.denied(lambda doc:self.service(doc,label).update(requestedPublicDomain="public.example"))
                self.denied(lambda doc:self.service(doc,label).update(publicTcpProxy=True))
                self.denied(lambda doc:self.service(doc,label).update(generatedPublicDomain=True))

    def test_no_wrong_customer_public_origin_or_port(self):
        self.denied(lambda doc:self.service(doc,"app").update(requestedPublicDomain="smarton-app-production.up.railway.app"))
        self.denied(lambda doc:self.service(doc,"app").update(port=8444))
        self.denied(lambda doc:self.service(doc,"idp-edge").update(requestedPublicDomain="smarton.4you-tech.com"))

    def test_no_automatic_deploy_or_root_override(self):
        for key,value in (("automaticDeployment",True),("startCommand","/bin/sh"),
                          ("predeployCommand","migrate"),("cron","* * * * *"),
                          ("runtimeUidOverride","0:0"),("replicas",2)):
            with self.subTest(property=key):
                self.denied(lambda doc:self.service(doc,"app").update({key:value}))

    def test_gateway_has_no_vault_writer_or_provider_secrets(self):
        self.denied(lambda doc:self.service(doc,"app")["databaseRoles"].append("vault_writer"))
        self.denied(lambda doc:self.service(doc,"app")["protectedVariableNames"].append("OPENAI_API_KEY"))
        self.denied(lambda doc:self.service(doc,"app")["expectedNonsecretRuntimeEnv"].update(SMARTON_PROVIDER_MODE="customer_api_key"))

    def test_customer_no_provider_or_google_execution(self):
        self.denied(lambda doc:self.service(doc,"app")["expectedNonsecretRuntimeEnv"].update(SMARTON_DELIVERY_AUTHORIZED="1"))
        self.denied(lambda doc:self.service(doc,"app")["expectedNonsecretRuntimeEnv"].update(SMARTON_GA4_ENABLE="1"))

    def test_key_no_secret_env_materialization(self):
        self.denied(lambda doc:self.service(doc,"key-enrollment")["protectedVariableNames"].append("SMARTON_KEY_ENROLLMENT_MASTER_KEY"))
        self.denied(lambda doc:self.service(doc,"key-enrollment")["expectedNonsecretRuntimeEnv"].update(OPENAI_API_KEY="fixture-only"))
        self.denied(lambda doc:self.service(doc,"key-enrollment")["expectedNonsecretRuntimeEnv"].update(SMARTON_KEY_ENROLLMENT_SECRET_SOURCE="railway-env"))

    def test_key_and_gateway_protected_mounts_not_optional(self):
        for label in ("app","key-enrollment"):
            with self.subTest(service=label):
                self.denied(lambda doc:self.service(doc,label).update(requiredProtectedReadOnlyMount=None))
                self.denied(lambda doc:self.service(doc,label)["requiredProtectedReadOnlyMount"].update(rootOwned=False))
                self.denied(lambda doc:self.service(doc,label)["requiredProtectedReadOnlyMount"].update(readOnly=False))
                self.denied(lambda doc:self.service(doc,label)["requiredProtectedReadOnlyMount"].update(fileOwnerMode="65534:65534:0666"))
        self.denied(lambda doc:self.service(doc,"key-enrollment")["requiredProtectedReadOnlyMount"]["files"].remove("scope.json"))

    def test_key_one_tenant_root_scope_and_literal_address(self):
        self.denied(lambda doc:self.service(doc,"key-enrollment")["requiredProtectedReadOnlyMount"].update(purpose="all tenants"))
        self.denied(lambda doc:self.service(doc,"key-enrollment").update(protocol="plain-http"))
        self.denied(lambda doc:self.service(doc,"app")["privateUpstreams"].__setitem__(1,"https://generic.public.example"))

    def test_no_bootstrap_secret_in_runtime(self):
        self.denied(lambda doc:self.service(doc,"db")["protectedVariableNames"].append("SMARTON_CUSTOMER_DB_ADMIN_PASSWORD"))
        self.denied(lambda doc:self.service(doc,"idp-db")["protectedVariableNames"].append("SMARTON_IDENTITY_DB_PASSWORD"))
        self.denied(lambda doc:doc["phases"].update(bootstrapAdminSecretRetainedInRuntime=True))

    def test_no_implicit_approval_or_removed_gate(self):
        self.denied(lambda doc:doc["unverifiedActivationGates"].clear())
        self.denied(lambda doc:doc["unverifiedActivationGates"].pop())
        self.denied(lambda doc:doc.update(publicDomainsApplyOnlyAfterIndependentAcceptance=False))
        self.denied(lambda doc:self.service(doc,"app").update(healthcheckIsAcceptance=True))

    def test_source_pin_is_immutable_in_proposal(self):
        self.denied(lambda doc:doc["criticalSourcePins"].__setitem__("Dockerfile.customer-key-enrollment","0"*40))

    def test_missing_modified_and_symlinked_source_denied(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for name in PINS:
                path=root/name
                path.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(SOURCE/name,path)
            self.assertTrue(validate_review(self.doc,root)["reviewValid"])
            path=root/"Dockerfile.customer-key-enrollment"
            exact=path.read_bytes()
            path.write_bytes(exact+b"# changed\n")
            with self.assertRaises(ReviewRejected):
                validate_review(self.doc,root)
            path.unlink()
            with self.assertRaises(OSError):
                validate_review(self.doc,root)
            path.symlink_to(SOURCE/"Dockerfile.customer-key-enrollment")
            with self.assertRaises(OSError):
                validate_review(self.doc,root)

    def test_duplicate_extra_and_nonfinite_json_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"review.json"
            path.write_text('{"reviewOnly":true,"reviewOnly":false}')
            with self.assertRaises(ReviewRejected):
                load_manifest(path)
            path.write_text('{"x":NaN}')
            with self.assertRaises(ReviewRejected):
                load_manifest(path)
        self.denied(lambda doc:doc.update(unexpected="private-secret-placeholder"))

    def test_cli_safe_review_and_hold(self):
        args=[sys.executable,"-m","deploy.smarton.customer_product_release_review",
              "--source-root",str(SOURCE),"--manifest",str(MANIFEST)]
        review=subprocess.run(args,cwd=ROOT,capture_output=True,text=True,check=False,timeout=5)
        self.assertEqual(review.returncode,0)
        self.assertFalse(json.loads(review.stdout)["productionReady"])
        force=subprocess.run(args+["--activation"],cwd=ROOT,capture_output=True,text=True,check=False,timeout=5)
        self.assertEqual(force.returncode,HOLD)
        self.assertFalse(json.loads(force.stdout)["activationAuthorized"])
        with tempfile.TemporaryDirectory() as td:
            bad=Path(td)/"bad.json"
            bad.write_text(json.dumps({"secret":"synthetic-sentinel-do-not-print"}))
            reject=subprocess.run(args[:-1]+[str(bad)],cwd=ROOT,capture_output=True,text=True,check=False,timeout=5)
            self.assertEqual(reject.returncode,HOLD)
            self.assertNotIn("synthetic-sentinel-do-not-print",reject.stdout+reject.stderr)

if __name__=="__main__":
    unittest.main()
