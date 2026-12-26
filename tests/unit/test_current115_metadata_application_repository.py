"""Synthetic UI/reviewer transaction tests; no durable store/DB/provider."""
import json,time,unittest
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address
from types import SimpleNamespace
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import SubjectBinding
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
from internal.runtime.current115_metadata_reviewer_identity import AUDIENCE,APPROVE,ReviewChallenge,policy_commitment
from internal.runtime.current115_metadata_review_action import DENY,MetadataReviewActionService
from internal.runtime.current115_metadata_application_repository import (
    MetadataReviewerRepository,MetadataAllocationRepository,REVIEW_ROLE,REVIEW_SQL,APPROVE_SQL,
)
from internal.skills.role_execution import ExecutionKey
from test_current115_a01_metadata_review_intent import fixture as intent_fixture

def h(v):return sha256(v.encode("ascii")).hexdigest()
class SyntheticActionStore:
    """Explicitly fake, non-durable test storage; never product fallback."""
    def __init__(self):self.pending={};self.actions={};self.used=set()
    def open_state(self,state):
        if state.challenge.nonce_sha in self.used or any(x.challenge.nonce_sha==state.challenge.nonce_sha for x in self.pending.values()):return False
        self.pending[state.state_sha]=state;return True
    def lookup_state(self,key):return self.pending.get(key)
    def consume_and_record(self,state,action):
        if self.pending.get(state.state_sha)!=state or state.challenge.nonce_sha in self.used:return False
        del self.pending[state.state_sha];self.used.add(state.challenge.nonce_sha);self.actions[state.challenge.nonce_sha]=action;return True
    def consume_denial(self,state):
        if self.pending.get(state.state_sha)!=state:return False
        del self.pending[state.state_sha];self.used.add(state.challenge.nonce_sha);return True
    def load_action(self,challenge):return self.actions.get(challenge.nonce_sha)

class SyntheticCursor:
    def __init__(self,rows):self.rows=rows
    def fetchone(self):return self.rows[0] if self.rows else None
    def fetchall(self):return self.rows
class SyntheticDB:
    """Mock only. No actual DB or durable state."""
    autocommit=False
    info=SimpleNamespace(transaction_status=SimpleNamespace(name="IDLE"))
    def __init__(self,stored,*,role=REVIEW_ROLE,ssl=True,deny=False,commit_fail=False):
        self.stored=stored;self.role=role;self.ssl=ssl;self.deny=deny;self.commit_fail=commit_fail
        self.calls=[];self.staged=[];self.committed=[];self.rollbacks=0;self.commit_calls=0;self.closed=False
    def execute(self,query,args=()):
        self.calls.append((query,args))
        if "FROM pg_roles r JOIN pg_stat_ssl" in query:
            return SyntheticCursor([("smarton",self.role,self.role,self.ssl,"10.42.0.2",True,"/CN=customer_strategy_metadata_review_service","/CN=synthetic-client-ca","0","0",True,True,True)])
        if query==REVIEW_SQL:return SyntheticCursor([(self.stored,)])
        if query==APPROVE_SQL:
            if self.deny:return SyntheticCursor([(False,)])
            self.staged.append(args);return SyntheticCursor([(True,)])
        return SyntheticCursor([])
    def rollback(self):self.rollbacks+=1;self.staged.clear()
    def commit(self):
        self.commit_calls+=1
        if self.commit_fail:raise RuntimeError("synthetic uncertain commit")
        self.committed.extend(self.staged);self.staged.clear()
    def close(self):self.closed=True

class ReviewRepositoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.now=int(time.time());self.nonce="n"*48;self.keys={"review":self.key.public_key()}
        self.issuer="https://synthetic-reviewer.example.test";self.bindings={"reviewer":SubjectBinding("tenant-a","reviewer-b")};self.acr={"mfa-high"}
        policy=policy_commitment(issuer=self.issuer,keys=self.keys,bindings=self.bindings,mfa_acr=self.acr)
        v=intent_fixture()
        for field in ("owner_review_until","launch_review_until","lease_until","hold_until","native_approval_until"):v[field]=self.now+60
        v["requested_review_until"]=self.now+40
        self.intent=prepare_review_intent(v,now=self.now)
        self.challenge=ReviewChallenge("tenant-a","customer-a","reviewer-b","owner-a","operator-a","worker-a","reviewer-a","broker-a",
            self.intent.commitment_sha256,h(self.nonce),policy,self.now+35)
        c=self.challenge
        self.stored=dict(tenant=c.tenant,customer_subject=c.customer_subject,reviewer_actor=c.reviewer_actor,owner_actor=c.owner_actor,
            operator_actor=c.operator_actor,worker_actor=c.worker_actor,launch_reviewer_actor=c.launch_reviewer_actor,broker_actor=c.broker_actor,
            intent_sha=c.intent_sha,nonce_sha=c.nonce_sha,identity_policy_sha=c.identity_policy_sha,intent=v,expires_at=c.expires_at)
        self.identity=VerifiedIdentity("tenant-a","reviewer-b",True)
        self.store=SyntheticActionStore();self.actions=MetadataReviewActionService(self.store,clock=lambda:self.now)
    def token(self,**changes):
        claims=dict(iss=self.issuer,sub="reviewer",aud=AUDIENCE,exp=self.now+30,iat=self.now,auth_time=self.now,nonce=self.nonce,acr="mfa-high",amr=["pwd","mfa"])
        claims.update(changes);return jwt.encode(claims,self.key,algorithm="RS256",headers={"kid":"review","typ":"JWT"})
    def open(self):return self.actions.open(identity=self.identity,challenge=self.challenge,canonical_record=self.intent.canonical_record)
    def submit(self,form,choice=APPROVE,**kw):
        args=dict(identity=self.identity,challenge=self.challenge,state_token=form.state_token,csrf_token=form.csrf_token,choice=choice)
        args.update(kw);return self.actions.submit(**args)
    def repo(self,db,enabled=True):
        return MetadataReviewerRepository(lambda:db,self.actions,expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca",issuer=self.issuer,keys=self.keys,bindings=self.bindings,
            mfa_acr=self.acr,enabled=enabled,clock=lambda:self.now)
    def test_ui_login_alone_no_action_wrong_csrf_and_replay(self):
        form=self.open();self.assertIsNotNone(form)
        self.assertFalse(form.display["execution_authorized"])
        self.assertEqual(form.display["intent_sha"],self.intent.commitment_sha256)
        self.assertIsNone(self.actions.load(self.challenge))
        self.assertFalse(self.submit(form,csrf_token="x"*43))
        self.assertFalse(self.submit(form,identity=VerifiedIdentity("tenant-a","other-actor",True)))
        self.assertIsNone(self.actions.load(self.challenge))
        self.assertTrue(self.submit(form));self.assertFalse(self.submit(form))
        self.assertEqual(self.actions.load(self.challenge).intent_sha,self.challenge.intent_sha)
    def test_explicit_denial_consumes_state(self):
        form=self.open();self.assertFalse(self.submit(form,choice=DENY));self.assertFalse(self.submit(form))
        self.assertIsNone(self.actions.load(self.challenge))
    def test_commit_after_verified_explicit_action(self):
        self.assertTrue(self.submit(self.open()))
        db=SyntheticDB(self.stored);result=self.repo(db).review(token=self.token(),expected_nonce=self.nonce)
        self.assertEqual(result.state,"REVIEW_COMMITTED")
        self.assertEqual(result.intent_sha,self.intent.commitment_sha256)
        self.assertEqual(result.action_sha,self.actions.load(self.challenge).action_sha)
        self.assertFalse(result.execution_authorized)
        self.assertEqual(len(db.committed),1);self.assertEqual(db.commit_calls,1);self.assertTrue(db.closed)
    def test_repository_ui_then_explicit_action_then_step_up_transaction(self):
        scope_db,action_db,review_db=(SyntheticDB(self.stored) for _ in range(3))
        sessions=iter((scope_db,action_db,review_db))
        repo=MetadataReviewerRepository(lambda:next(sessions),self.actions,expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca",issuer=self.issuer,keys=self.keys,bindings=self.bindings,
            mfa_acr=self.acr,enabled=True,clock=lambda:self.now)
        form=repo.open_form(identity=self.identity,expected_nonce=self.nonce)
        self.assertIsNotNone(form);self.assertIsNone(self.actions.load(self.challenge));self.assertEqual(scope_db.committed,[])
        self.assertTrue(repo.submit_action(identity=self.identity,expected_nonce=self.nonce,state_token=form.state_token,
            csrf_token=form.csrf_token,choice=APPROVE))
        self.assertEqual(action_db.committed,[]) # UI state store separate, not a DB review.
        result=repo.review(token=self.token(),expected_nonce=self.nonce)
        self.assertEqual(result.state,"REVIEW_COMMITTED");self.assertEqual(len(review_db.committed),1)
        self.assertTrue(scope_db.closed and action_db.closed and review_db.closed)
    def test_default_off_and_no_action(self):
        db=SyntheticDB(self.stored)
        self.assertEqual(self.repo(db,enabled=False).review(token=self.token(),expected_nonce=self.nonce).state,"HOLD_DISABLED")
        self.assertIsNone(self.repo(db,enabled=False).open_form(identity=self.identity,expected_nonce=self.nonce))
        self.assertFalse(self.repo(db,enabled=False).submit_action(identity=self.identity,expected_nonce=self.nonce,state_token="x",csrf_token="x",choice=APPROVE))
        self.assertEqual(db.calls,[])
        self.open()
        db=SyntheticDB(self.stored);self.assertEqual(self.repo(db).review(token=self.token(),expected_nonce=self.nonce).state,"HOLD_DENIED")
        self.assertEqual(db.committed,[]);self.assertGreater(db.rollbacks,0)
    def test_wrong_role_tls_intent_signature_and_db_denial(self):
        self.assertTrue(self.submit(self.open()))
        for db,token in ((SyntheticDB(self.stored,role="wrong"),self.token()),(SyntheticDB(self.stored,ssl=False),self.token()),
                         (SyntheticDB(dict(self.stored,intent_sha=h("wrong"))),self.token()),
                         (SyntheticDB(self.stored),self.token(aud="wrong")),
                         (SyntheticDB(self.stored,deny=True),self.token())):
            with self.subTest():
                self.assertEqual(self.repo(db).review(token=token,expected_nonce=self.nonce).state,"HOLD_DENIED")
                self.assertEqual(db.committed,[]);self.assertEqual(db.commit_calls,0);self.assertGreater(db.rollbacks,0)
    def test_ambiguous_commit_is_not_success_or_retry(self):
        self.assertTrue(self.submit(self.open()))
        db=SyntheticDB(self.stored,commit_fail=True)
        r=self.repo(db).review(token=self.token(),expected_nonce=self.nonce)
        self.assertEqual(r.state,"HOLD_COMMIT_UNKNOWN");self.assertFalse(r.execution_authorized)
        self.assertEqual(db.commit_calls,1);self.assertEqual(len(db.staged),0)
    def test_runtime_entry_default_off_no_connection(self):
        v=self.stored["intent"]
        key=ExecutionKey(v["tenant_id"],v["subject"],v["job_id"],v["worker_actor"],1)
        def forbidden():raise AssertionError("no connection")
        repo=MetadataAllocationRepository(forbidden, key,lambda _:None)
        out=repo.allocate(authority=None,native_request=v["request_key"],request_sha=v["request_sha"],review=None)
        self.assertEqual(out.state,"HOLD_DISABLED");self.assertIsNone(out.epoch);self.assertFalse(out.execution_authorized)
    def test_runtime_enabled_mock_without_actual_authority_or_review_denies(self):
        v=self.stored["intent"]
        key=ExecutionKey(v["tenant_id"],v["subject"],v["job_id"],v["worker_actor"],1)
        def forbidden():raise AssertionError("no connection for invalid authority")
        repo=MetadataAllocationRepository(forbidden,key,lambda _:None,metadata_enabled=True,
            expected_server=IPv4Address("10.42.0.2"),client_dn="/CN=role_attempt_runtime",issuer_dn="/CN=synthetic-client-ca")
        out=repo.allocate(authority=None,native_request=v["request_key"],request_sha=v["request_sha"],review=None)
        self.assertEqual(out.state,"HOLD_DENIED");self.assertIsNone(out.epoch);self.assertFalse(out.legacy_binding_authorized)
    def test_actual_allocation_hook_remains_unreviewed_hold(self):
        import importlib.util
        from pathlib import Path
        path=Path(__file__).resolve().parents[1]/"postgres/current115_metadata_allocation_positive_hook.py"
        spec=importlib.util.spec_from_file_location("metadata_allocation_hold_fixture",path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        with self.assertRaises(module.Hold):module.require_reviewed_activation()
if __name__=="__main__":unittest.main()
