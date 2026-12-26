"""Source-only fixture activation/HTTP/browser contract tests; no active realm."""
import json,os,sqlite3,subprocess,tempfile,unittest
from pathlib import Path
from urllib.parse import urlencode
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding,INITIAL_AUTH,DECISION_STEP_UP,ISSUER,reviewer_authorization_url
from internal.runtime import current115_metadata_reviewer_fixture_http as h
from current115_native_metadata_reviewer_activation import (
    Hold, NATIVE_SCOPE,NATIVE_PLAN,NATIVE_PURPOSE,ISSUER_PURPOSE,parse_parent,parse_issuer,
    SyntheticRealmMaterial,compile_synthetic_realm,issuer_projection,sha,require_reviewed_activation,root_readonly_fd,scratch_identity_db_plan,prepare_protected_issuer_mount,
)
import current115_native_metadata_reviewer_browser as b

ROOT=Path(__file__).resolve().parents[2]
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
class SourceOnlyReviewerTest(unittest.TestCase):
    def setUp(self):
        self.now=1700000000
        self.binding=ReviewerBinding("fixture-tenant-a","11111111-2222-4333-8444-555555555555","fixture-independent-reviewer","fixture-customer","fixture-owner","fixture-operator","fixture-worker","fixture-launch","fixture-a15","fixture-proposed-broker")
        self.material=SyntheticRealmMaterial(self.binding.external_sub,"fixture-metadata-reviewer-123456abcdef","P"*43+"-Az1!","a"*40,"s"*43)
        self.realm=compile_synthetic_realm(self.material,self.binding)
        self.parent_raw=("\n".join((NATIVE_SCOPE,"1234567890123456789","a"*64,NATIVE_PLAN,"10.10.0.0/24","b"*64,str(self.now+900),NATIVE_PURPOSE))+"\n").encode("ascii")
        self.parent=parse_parent(self.parent_raw,expected_sha=sha(self.parent_raw),now=self.now)
        self.descriptor=dict(purpose=ISSUER_PURPOSE,fixture_only=True,parent_approval_sha=self.parent.digest,native_request_sha=self.parent.request_sha,parent_cluster=self.parent.system_identifier,reviewer_db_cluster="9876543210123456789",reviewer_actor=self.binding.reviewer_actor,reviewer_external_sub=self.binding.external_sub,reviewer_db_cidr="10.11.0.0/24",reviewer_ui_cidr="10.12.0.0/24",reviewer_db_ip="10.11.0.10",issuer_db_ip="10.11.0.11",issuer_ui_ip="10.12.0.10",reviewer_ui_ip="10.12.0.11",active_realm_sha=sha(self.realm),reviewer_db_ca_sha="c"*64,reviewer_db_cert_sha="d"*64,issuer_ca_sha="e"*64,issuer_cert_sha="f"*64,ui_ca_sha="1"*64,ui_cert_sha="2"*64,expires_at=self.now+600)
    def parse(self,record=None):
        raw=canonical(self.descriptor if record is None else record)
        return parse_issuer(raw,expected_sha=sha(raw),parent=self.parent,binding=self.binding,now=self.now)
    def test_protected_parent_and_independent_issuer_projection(self):
        approved=self.parse();projection=issuer_projection(approved,self.realm)
        self.assertEqual(len(projection.splitlines()),11)
        self.assertEqual(projection.splitlines()[0].decode(),ISSUER_PURPOSE)
        self.assertIn(sha(self.realm).encode(),projection)
        for value in (self.material.password,self.material.otp,self.material.client_secret):
            self.assertTrue(value.encode() not in projection)
        with self.assertRaises(Hold):issuer_projection(approved,self.realm+b" ")
        self.assertEqual(approved.parent.request_sha,self.parent.request_sha)
    def test_wrong_scope_identity_network_epoch_or_expiry_denied(self):
        old=self.parent_raw.replace(NATIVE_PURPOSE.encode(),b"SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1")
        with self.assertRaises(Hold):parse_parent(old,expected_sha=sha(old),now=self.now)
        for fields in ({"reviewer_db_cluster":self.parent.system_identifier},{"reviewer_actor":self.binding.owner_actor},{"reviewer_external_sub":"fake"},{"reviewer_db_cidr":"10.10.0.0/24"},{"reviewer_ui_cidr":"10.11.0.0/24"},{"reviewer_ui_cidr":"8.8.8.0/24"},{"issuer_db_ip":"10.11.0.10"},{"reviewer_ui_ip":"10.12.0.10"},{"expires_at":self.now},{"expires_at":self.now+901},{"parent_approval_sha":"0"*64},{"fixture_only":False},{"broker_epoch":1}):
            with self.subTest(field=tuple(fields)),self.assertRaises(Hold):self.parse(dict(self.descriptor,**fields))
    def test_synthetic_realm_exact_independent_single_identity_no_decision(self):
        realm=json.loads(self.realm);client=realm["clients"][0]
        self.assertTrue(realm["enabled"] and client["enabled"])
        self.assertFalse(client["consentRequired"] or client["directAccessGrantsEnabled"] or client["serviceAccountsEnabled"] or client["fullScopeAllowed"])
        self.assertEqual(len(realm["users"]),1)
        user=realm["users"][0]
        self.assertEqual(user["id"],self.binding.external_sub)
        self.assertEqual([x["type"] for x in user["credentials"]],["password","otp"])
        self.assertFalse(any(k in user for k in ("realmRoles","clientRoles","roles","attributes","groups")))
        self.assertEqual(client["optionalClientScopes"],[])
        # Compiled in-memory synthetic bytes only; baked realm remains disabled.
        with self.assertRaises(Hold):require_reviewed_activation()
        with self.assertRaises(h.Hold):h.require_reviewed_listener()
        with self.assertRaises(b.Hold):b.guard()
    def test_root_FD_readonly_singlelink_and_mode(self):
        if os.geteuid()!=0:self.skipTest("root-only fixture file check")
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"synthetic-root-approval";p.write_bytes(self.parent_raw);p.chmod(0o400)
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                self.assertEqual(root_readonly_fd(fd),self.parent_raw)
                p.chmod(0o440)
                with self.assertRaises(Hold):root_readonly_fd(fd)
                p.chmod(0o400);os.link(p,Path(t)/"extra-link")
                with self.assertRaises(Hold):root_readonly_fd(fd)
            finally:os.close(fd)
    def test_isolated_identity_db_plan_and_mount_activation_guard(self):
        plan=scratch_identity_db_plan(issuer_db_ip="10.11.0.11",reviewer_db_cidr="10.11.0.0/24")
        self.assertTrue(plan["fixture_only"])
        self.assertEqual(plan["db_role"],"smarton_metadata_reviewer_idp")
        self.assertEqual(plan["db_name"],"smarton_metadata_reviewer_fixture_identity")
        self.assertIn("10.11.0.11/32 scram-sha-256",plan["pg_hba"])
        self.assertNotIn("smarton_identity ",plan["bootstrap_sql"])
        self.assertNotIn("customer_strategy_metadata_review_service",plan["bootstrap_sql"])
        with self.assertRaises(Hold):prepare_protected_issuer_mount(work=Path("/nonexistent/closed-fixture"),approval=self.parse(),active_realm=self.realm,db_password="p"*43,db_ca_pem=b"",db_cert_pem=b"",issuer_ca_pem=b"",issuer_cert_pem=b"",issuer_key_pem=b"")
        with self.assertRaises(Hold):scratch_identity_db_plan(issuer_db_ip="10.10.0.1",reviewer_db_cidr="10.11.0.0/24")
    def test_durable_initial_auth_and_separate_stepup_never_replay(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"synthetic-auth.sqlite";store=h.FixtureAuthTransactions(path,clock=lambda:self.now)
            initial=store.open(purpose=INITIAL_AUTH,binding_token="b"*43,nonce="n"*43,expires_at=self.now+120)
            with self.assertRaises(h.Hold):store.claim(state=initial.state,binding_token="x"*43)
            claim=store.claim(state=initial.state,binding_token="b"*43)
            self.assertEqual(claim.purpose,INITIAL_AUTH)
            with self.assertRaises(h.Hold):store.claim(state=initial.state,binding_token="b"*43)
            self.assertFalse(store.redeem_initial(DECISION_STEP_UP,initial.nonce))
            self.assertTrue(store.redeem_initial(INITIAL_AUTH,initial.nonce))
            self.assertFalse(store.redeem_initial(INITIAL_AUTH,initial.nonce))
            identity=VerifiedIdentity(self.binding.tenant,self.binding.reviewer_actor,True)
            session=store.make_session(identity,binding=self.binding,expires_at=self.now+300)
            self.assertEqual(store.session(session),(identity,self.now+300))
            self.assertIsNone(store.session("x"*43))
            with self.assertRaises(h.Hold):store.open(purpose=DECISION_STEP_UP,binding_token="x"*43,nonce="s"*43,expires_at=self.now+45)
            step=store.open(purpose=DECISION_STEP_UP,binding_token=session,nonce="s"*43,expires_at=self.now+45)
            self.assertTrue(step.state!=initial.state and step.challenge!=initial.challenge and step.nonce!=initial.nonce)
            second=store.claim(state=step.state,binding_token=session)
            self.assertEqual(second.purpose,DECISION_STEP_UP)
            self.assertTrue(store.terminal(second))
            with self.assertRaises(h.Hold):store.claim(state=step.state,binding_token=session)
            with sqlite3.connect(path) as c:
                rows=c.execute("SELECT purpose,phase,nonce,verifier FROM auth_tx ORDER BY purpose").fetchall()
                self.assertEqual(rows,[("DECISION_STEP_UP","FAILED",None,None),("INITIAL_AUTH","CONSUMED",None,None)])
                self.assertEqual(c.execute("SELECT count(*) FROM reviewer_session").fetchone(),(1,))
    def test_expired_or_unbound_stepup_no_retry(self):
        with tempfile.TemporaryDirectory() as t:
            clock=[self.now];store=h.FixtureAuthTransactions(Path(t)/"auth.sqlite",clock=lambda:clock[0])
            with self.assertRaises(h.Hold):store.open(purpose=DECISION_STEP_UP,binding_token="b"*43,nonce="s"*43,expires_at=self.now+20)
            a=store.open(purpose=INITIAL_AUTH,binding_token="b"*43,nonce="n"*43,expires_at=self.now+1)
            clock[0]+=2
            with self.assertRaises(h.Hold):store.claim(state=a.state,binding_token="b"*43)
    def test_exact_callback_form_and_browser_authorize_contract(self):
        q=urlencode({"code":"c"*32,"state":"s"*43,"iss":ISSUER,"session_state":"fixture"})
        self.assertEqual(h.callback_query(q),("c"*32,"s"*43))
        for bad in (q+"&state="+"x"*43,q+"&actor=other",q.replace("identity.metadata-reviewer","identity.customer")):
            with self.assertRaises(h.Hold):h.callback_query(bad)
        form=dict(state_token="s"*43,csrf_token="c"*43,choice="APPROVE_METADATA_ONLY")
        self.assertEqual(h.decision_form(urlencode(form).encode()),form)
        with self.assertRaises(h.Hold):h.decision_form(urlencode(dict(form,actor="other")).encode())
        with self.assertRaises(h.Hold):h.cookies(h.SESSION_COOKIE+"="+"s"*43+"; "+h.SESSION_COOKIE+"="+"x"*43)
        url=reviewer_authorization_url(purpose=INITIAL_AUTH,server_state="a"*43,server_nonce="b"*43,pkce_challenge="c"*43)
        self.assertEqual(b.exact_authorize(url),("a"*43,"b"*43,"c"*43))
        with self.assertRaises(b.Hold):b.exact_authorize(url+"&choice=APPROVE_METADATA_ONLY")
    def test_active_entry_no_review_cold_shell_refusal(self):
        p=subprocess.run(["bash",str(ROOT/"deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh")],capture_output=True,timeout=5)
        self.assertEqual(p.returncode,78);self.assertEqual(p.stdout,b"")
        self.assertEqual(p.stderr,b"SMARTon native metadata reviewer fixture activation HOLD\n")
if __name__=="__main__":unittest.main()
