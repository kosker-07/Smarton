"""Synthetic UI route, durable store RPC and current-context contract mocks."""
import json,re,unittest
from hashlib import sha256
from ipaddress import IPv4Address
from internal.runtime.current115_metadata_review_ui import MetadataReviewUI,DECISION_PATH,CALLBACK_PATH
from internal.runtime.current115_metadata_review_action import PendingAction
from internal.runtime.current115_metadata_reviewer_identity import ReviewAction,APPROVE,action_commitment
from internal.runtime.current115_metadata_ui_store_repository import (
    PostgresMetadataActionStore,_OPEN,_LOOKUP,_CONSUME,_LOAD,
)
from internal.runtime.current115_metadata_application_repository import (
    MetadataReviewerRepository,MetadataCurrentContext,review_intent_from_context,
)
import test_current115_metadata_application_repository as mock
SyntheticDB=mock.SyntheticDB
SyntheticCursor=mock.SyntheticCursor

class StoreDB(SyntheticDB):
    def __init__(self,stored,pending,action):
        super().__init__(stored);self.pending=pending;self.action=action
    def execute(self,query,args=()):
        if query in (_OPEN,_CONSUME):
            self.calls.append((query,args));self.staged.append(args);return SyntheticCursor([(True,)])
        if query==_LOOKUP:
            self.calls.append((query,args));return SyntheticCursor([(self.pending,)])
        if query==_LOAD:
            self.calls.append((query,args));return SyntheticCursor([(self.action,)])
        return super().execute(query,args)

class DurableUIStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):mock.ReviewRepositoryTests.setUpClass()
    def setUp(self):
        self.fixture=mock.ReviewRepositoryTests()
        self.fixture.setUp()
    def test_ui_native_route_requires_explicit_form_before_step_up(self):
        f=self.fixture
        read,post,review=(SyntheticDB(f.stored) for _ in range(3));connections=iter((read,post,review))
        repo=MetadataReviewerRepository(lambda:next(connections),f.actions,expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca",
            issuer=f.issuer,keys=f.keys,bindings=f.bindings,mfa_acr=f.acr,enabled=True,clock=lambda:f.now)
        ui=MetadataReviewUI(repo,enabled=True)
        form=ui.get_decision(path=DECISION_PATH,identity=f.identity,server_nonce=f.nonce)
        self.assertEqual(form.state,"AWAIT_EXPLICIT_ACTION");self.assertIn("Held amount (minor)",form.html)
        self.assertIn("No provider call",form.html);self.assertIsNone(f.actions.load(f.challenge))
        state=re.search(r'name="state_token" value="([^"]+)"',form.html)[1]
        csrf=re.search(r'name="csrf_token" value="([^"]+)"',form.html)[1]
        self.assertEqual(ui.post_decision(path=DECISION_PATH,identity=f.identity,server_nonce=f.nonce,
            form={"state_token":state,"csrf_token":csrf,"choice":APPROVE,"action_sha":"fake"}).status,400)
        action=ui.post_decision(path=DECISION_PATH,identity=f.identity,server_nonce=f.nonce,
            form={"state_token":state,"csrf_token":csrf,"choice":APPROVE})
        self.assertEqual(action.state,"STEP_UP_REQUIRED");self.assertEqual(post.committed,[])
        decision=ui.complete_step_up(path=CALLBACK_PATH,token=f.token(),server_nonce=f.nonce)
        self.assertEqual(decision.state,"METADATA_REVIEW_COMMITTED");self.assertEqual(len(review.committed),1)
    def test_store_fixed_rpc_commit_and_readback_shape_only(self):
        f=self.fixture;c=f.challenge;state=PendingAction("a"*64,"b"*64,c,f.now+20)
        digest=action_commitment(tenant=c.tenant,actor=c.reviewer_actor,intent_sha=c.intent_sha,nonce_sha=c.nonce_sha,
            policy_sha=c.identity_policy_sha,expires_at=state.expires_at)
        action=ReviewAction(c.tenant,c.reviewer_actor,c.intent_sha,c.nonce_sha,c.identity_policy_sha,APPROVE,state.expires_at,digest)
        ch={k:f.stored[k] for k in ("tenant","customer_subject","reviewer_actor","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","broker_actor","intent_sha","nonce_sha","identity_policy_sha","expires_at")}
        pending=dict(state_sha=state.state_sha,csrf_sha=state.csrf_sha,expires_at=state.expires_at,challenge=ch)
        a={k:getattr(action,k) for k in ("tenant","actor","intent_sha","nonce_sha","policy_sha","choice","expires_at","action_sha")}
        dbs=[StoreDB(f.stored,pending,a) for _ in range(4)];sessions=iter(dbs)
        store=PostgresMetadataActionStore(lambda:next(sessions),expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca",enabled=True)
        self.assertTrue(store.open_state(state));self.assertEqual(store.lookup_state(state.state_sha),state)
        self.assertTrue(store.consume_and_record(state,action));self.assertEqual(store.load_action(c),action)
        self.assertEqual([d.commit_calls for d in dbs],[1,0,1,0])
        self.assertGreater(dbs[1].rollbacks,0);self.assertGreater(dbs[3].rollbacks,0)
    def test_store_default_disabled_no_connection(self):
        def forbidden():raise AssertionError("no connection")
        store=PostgresMetadataActionStore(forbidden,expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca")
        self.assertIsNone(store.load_action(self.fixture.challenge))
    def test_context_intent_uses_supplied_exact_nonsecret_context_not_new_digests(self):
        f=self.fixture;v=dict(f.stored["intent"])
        missing=("proposed_metadata_reviewer_actor","proposed_broker_actor","native_approval_sha","native_approval_purpose",
                 "native_approval_until","scratch_identity_commitment_sha","requested_review_until","review_profile")
        raw={k:value for k,value in v.items() if k not in missing}
        ctx=MetadataCurrentContext(json.dumps(raw,sort_keys=True,separators=(",",":")).encode("ascii"))
        out=review_intent_from_context(ctx,proposed_reviewer=v["proposed_metadata_reviewer_actor"],proposed_broker=v["proposed_broker_actor"],
            native_approval_sha=v["native_approval_sha"],native_approval_purpose=v["native_approval_purpose"],native_approval_until=v["native_approval_until"],
            scratch_sha=v["scratch_identity_commitment_sha"],requested_until=v["requested_review_until"],now=f.now)
        self.assertEqual(out.commitment_sha256,f.intent.commitment_sha256);self.assertFalse(out.execution_authorized)
        raw.pop("hold_commitment_sha")
        with self.assertRaises(ValueError):review_intent_from_context(MetadataCurrentContext(json.dumps(raw).encode("ascii")),
            proposed_reviewer=v["proposed_metadata_reviewer_actor"],proposed_broker=v["proposed_broker_actor"],
            native_approval_sha=v["native_approval_sha"],native_approval_purpose=v["native_approval_purpose"],native_approval_until=v["native_approval_until"],
            scratch_sha=v["scratch_identity_commitment_sha"],requested_until=v["requested_review_until"],now=f.now)
if __name__=="__main__":unittest.main()
