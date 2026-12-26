"""Static integrated actual reviewer-only fixture source preflight.
No native/browser/DB/Docker/role/approval execution, no enabling guards.
"""
import ast,inspect,json,os,signal,subprocess,sys,tempfile,time,unittest
from unittest.mock import patch
from hashlib import sha256
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from dataclasses import asdict
from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding
from internal.runtime.current115_metadata_reviewer_identity import native_policy_commitment
from internal.runtime import current115_metadata_reviewer_fixture_http as app
from customer_current115_native_metadata_review_e2e_ci import launch_helper_source,exact,swap,CLAIM,CLAIM_BLOB
import current115_native_reviewer_e2e_host as host
from current115_native_reviewer_e2e_host import require_reviewed_e2e,Hold,cleanup_steps,remove_labeled,terminate_browser_group,remove_reserved_dir
from tests.postgres.current115_metadata_review_ui_positive_hook import run_actual_native_review
from current115_native_reviewer_app_child import parse_config,Hold as ChildHold
from current115_native_reviewer_browser_child import PHASES

ROOT=Path(__file__).resolve().parents[2]
def canon(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
class IntegratedSourceTest(unittest.TestCase):
    def test_pure_helper_and_generated_claim_source_compiles_not_executes(self):
        helper=launch_helper_source()
        tree=ast.parse(helper);compile(tree,"<review-only-helper>","exec")
        bridge=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="bridge")
        # Only text-replacement statements, never actual guarded bridge/exec.
        body=[]
        for node in bridge.body[1:]:
            if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ns" for t in node.targets):break
            body.append(node)
        assert all(not isinstance(x,ast.Expr) or not isinstance(x.value,ast.Call) for x in body)
        fn=ast.FunctionDef(name="compile_generated_claim_only",args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=body+[ast.Return(ast.Name("code",ast.Load()))],decorator_list=[],type_params=[])
        ns={"exact":exact,"swap":swap,"CLAIM":CLAIM,"CLAIM_BLOB":CLAIM_BLOB}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),"<pure-text-transform>","exec"),ns)
        code=ns["compile_generated_claim_only"]();compile(code,"<generated-claim-source-only>","exec")
        self.assertIn("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1",code)
        self.assertIn("smarton.scratch.native-a01-metadata-review",code)
        self.assertIn("install_metadata_overlay(panel,check)",code)
        self.assertIn("with reviewer_environment(panel,key,request_sha,work,check)",code)
        self.assertIn("prepare_operator_before_claim",code)
        self.assertIn("metadata_e2e_one_decision_zero_epoch_scope_retired",code)
        self.assertIn("cleanup_steps(actions)",code)
        self.assertIn("native_original_source_unchanged",code)
        self.assertIn("volume_created=True\n        cmd",code)
        self.assertIn("container_created=True\n        cmd",code)
        self.assertNotIn("SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1",code)
    def test_preclaim_operator_hook_after_manifest_before_actual_claim(self):
        source=launch_helper_source();tree=ast.parse(source)
        fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="prepare_measured_source")
        ns={"swap":swap}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),"<pure-prepare-transform>","exec"),ns)
        original=exact("tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py","5160d13408d7d38c5e001c46c3cc44645ef7e00a")
        edited=ns["prepare_measured_source"](original);compile(edited,"<prepared-source-only>","exec")
        self.assertIn('prepare_operator_before_claim(panel,STATE["authority"])\n    claim_actual(panel,key,envelope)',edited)
        self.assertLess(edited.index("managed_openai_a01_review_binding VALUES"),edited.index('prepare_operator_before_claim(panel,STATE["authority"])'))
    def test_protected_bind_projection_no_raw_nonce_or_shape_authority(self):
        v=dict(purpose=app.BIND_PURPOSE,root_scope_sha="a"*64,intent_sha="b"*64,identity_policy_sha="c"*64,nonce_sha="d"*64,reviewer_actor="fixture-independent-metadata-reviewer",expires_at=1700000030)
        raw=canon(v);p=app.parse_root_bound_projection(raw)
        self.assertEqual(p.witness.root_scope_sha,"a"*64);self.assertEqual(p.file_sha,sha256(raw).hexdigest())
        self.assertFalse(hasattr(p,"server_nonce"))
        for changes in ({"server_nonce":"s"*43},{"purpose":"fake"},{"intent_sha":"bad"}):
            with self.assertRaises(app.Hold):app.parse_root_bound_projection(canon(dict(v,**changes)))
        self.assertFalse(app.registered_scope_current(projection=p,ui=None,binding=None,server_nonce="s"*43))
    def test_exact_child_config_native_policy_and_private_addresses(self):
        b=ReviewerBinding("fixture-tenant-a","11111111-2222-4333-8444-555555555555","fixture-independent-metadata-reviewer","fixture-person","fixture-owner","fixture-operator","synthetic-A01-worker","synthetic-independent-A01-launch","synthetic-A15-reviewer","fixture-proposed-metadata-broker")
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key();pem=k.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        policy=native_policy_commitment(binding=b,keys={"fixture-key":k})
        v=dict(purpose="SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_CHILD_FIXTURE_V1",fixture_only=True,issuer_approval_sha="a"*64,native_approval_sha="b"*64,native_request_sha="c"*64,
          binding=asdict(b),keys_pem={"fixture-key":pem},identity_policy_sha=policy,issuer_ip="10.31.0.10",ui_ip="10.31.0.11",ui_cidr="10.31.0.0/24",db_ip="10.32.0.10",db_cidr="10.32.0.0/24",db_client_dn="/CN=customer_strategy_metadata_review_service",db_issuer_dn="/CN=fixture-ca",issuer_ca_sha="d"*64,issuer_cert_sha="e"*64,ui_cert_sha="f"*64,db_ca_sha="1"*64,db_client_cert_sha="2"*64,operator_until=int(time.time())+300)
        raw=canon(v);actual,binding,keys=parse_config(raw,sha256(raw).hexdigest())
        self.assertEqual(binding,b);self.assertEqual(native_policy_commitment(binding=binding,keys=keys),policy)
        for fields in ({"db_ip":"10.31.0.12","db_cidr":"10.31.0.0/24"},{"db_client_dn":"/CN=snapshot_owner"},{"identity_policy_sha":"0"*64},{"fixture_only":False}):
            raw=canon(dict(v,**fields))
            with self.assertRaises((ChildHold,ValueError)):parse_config(raw,sha256(raw).hexdigest())
    def test_exact_shared_reviewed_bind_projection_hook_api(self):
        sig=inspect.signature(run_actual_native_review)
        self.assertEqual(tuple(sig.parameters),("panel","runtime","authority","native_request","request_sha","protected_scope","bind_projection_path","browser_driver","check"))
        source=inspect.getsource(run_actual_native_review)
        self.assertIn("bind_projection_path=bind_projection_path",source)
        self.assertIn("bind_projection_sha=bind_sha",source)
    def test_partial_resource_reservation_and_label_checked_cleanup(self):
        class FakePanel:
            def cmd(self,*args):raise RuntimeError("simulated partial create")
        # Only test the pure reservation ordering. No actual Docker command.
        fixture=object.__new__(host.ReviewerEnvironment)
        fixture.panel=FakePanel();fixture.prefix="smarton-fixture-test";fixture.token="test-label";fixture.containers=[];fixture.networks=[]
        with patch.object(host,"inspect_resource",return_value=None):
            with self.assertRaises(RuntimeError):fixture.make_network("test", "10.1.0.0/24")
            with self.assertRaises(RuntimeError):fixture.start("smarton-fixture-test-app",[],"app")
        self.assertEqual(fixture.networks,["smarton-fixture-test-test"])
        self.assertEqual(fixture.containers,["smarton-fixture-test-app"])
        calls=[]
        with patch.object(host,"inspect_resource",return_value={"Config":{"Labels":{"fixture":"wrong"}}}):
            with self.assertRaises(Hold):remove_labeled(lambda *args:calls.append(args),"container","smarton-fixture-test-app","fixture","expected")
        self.assertEqual(calls,[])
        with patch.object(host,"inspect_resource",side_effect=[{"Config":{"Labels":{"fixture":"expected"}}},None]):
            remove_labeled(lambda *args:calls.append(args),"container","smarton-fixture-test-app","fixture","expected")
        self.assertEqual(calls,[("docker","rm","-f","-v","smarton-fixture-test-app")])
    def test_cleanup_continues_after_exception_and_distinct_actual_local_process_group(self):
        actions=[]
        with tempfile.TemporaryDirectory() as t:
            scratch=Path(t)/"reserved";scratch.mkdir(mode=0o700)
            def fail():
                actions.append("first-fails");raise RuntimeError("synthetic injected cleanup failure")
            def after():actions.append("second")
            with self.assertRaises(Hold):cleanup_steps([("synthetic-failure",fail),("reserved-dir",lambda:remove_reserved_dir(scratch)),("later",after)])
            self.assertEqual(actions,["first-fails","second"]);self.assertFalse(scratch.exists())
        # Real harmless local synthetic subprocess group, NO browser/DB/host.
        code="import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']); print(p.pid,flush=True); time.sleep(60)"
        p=subprocess.Popen([sys.executable,"-c",code],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            child=int(p.stdout.readline())
            terminate_browser_group(p)
            self.assertIsNotNone(p.poll())
            self.assertTrue(p.stdout.closed and p.stderr.closed)
            deadline=time.time()+3
            proc=Path("/proc")/str(child)/"stat"
            while time.time()<deadline:
                try:status=proc.read_text().rsplit(")",1)[1].split()[0]
                except FileNotFoundError:break
                if status=="Z":break
                time.sleep(.02)
            try:self.assertEqual(proc.read_text().rsplit(")",1)[1].split()[0],"Z")
            except FileNotFoundError:pass
        finally:
            if p.poll() is None:terminate_browser_group(p)
    def test_exact_browser_phase_order_and_closed_activation(self):
        self.assertEqual(PHASES,("INITIAL_AUTHENTICATED","READY_FOR_NATIVE_CLAIM","FORM_OPENED","ACTION_STORED","REVIEW_CALLBACK","CALLBACK_REPLAY_REFUSED","FORM_REPLAY_REFUSED"))
        with self.assertRaises(Hold):require_reviewed_e2e()
        with self.assertRaises(app.Hold):app.require_reviewed_listener()
if __name__=="__main__":unittest.main()
