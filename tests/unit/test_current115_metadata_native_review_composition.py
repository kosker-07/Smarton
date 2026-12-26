"""Synthetic exact release native identity -> UI action -> repository mocks."""
import uuid,jwt,unittest
from ipaddress import IPv4Address
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_metadata_reviewer_native_identity import (
    ReviewerBinding,ReviewerNativeIdentityVerifier,ISSUER,AUDIENCE,INITIAL_AUTH,
)
from internal.runtime.current115_metadata_reviewer_identity import native_policy_commitment,ReviewChallenge,APPROVE
from internal.runtime.current115_metadata_application_repository import MetadataReviewerRepository
from internal.runtime.current115_metadata_review_ui import NativeMetadataReviewUI,DECISION_PATH,CALLBACK_PATH
import test_current115_metadata_application_repository as mock

class NativeReviewCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):mock.ReviewRepositoryTests.setUpClass()
    def setUp(self):
        f=mock.ReviewRepositoryTests();f.setUp();self.f=f
        self.external=str(uuid.UUID("12345678-1234-4321-8765-123456789abc"))
        v=f.stored["intent"]
        self.binding=ReviewerBinding(v["tenant_id"],self.external,v["proposed_metadata_reviewer_actor"],v["subject"],v["owner_actor"],v["operator_actor"],v["worker_actor"],v["launch_reviewer_actor"],v["configuration_reviewer_actor"],v["proposed_broker_actor"])
        self.policy=native_policy_commitment(binding=self.binding,keys=f.keys)
        f.stored=dict(f.stored,identity_policy_sha=self.policy)
        f.challenge=ReviewChallenge(f.challenge.tenant,f.challenge.customer_subject,f.challenge.reviewer_actor,f.challenge.owner_actor,f.challenge.operator_actor,
            f.challenge.worker_actor,f.challenge.launch_reviewer_actor,f.challenge.broker_actor,f.challenge.intent_sha,f.challenge.nonce_sha,self.policy,f.challenge.expires_at)
        self.bindings={self.external:SubjectBinding(self.binding.tenant,self.binding.reviewer_actor)}
    def token(self,nonce,**changes):
        f=self.f;claims=dict(iss=ISSUER,sub=self.external,aud=AUDIENCE,exp=f.now+30,iat=f.now,auth_time=f.now,nonce=nonce,acr="2",amr=["pwd","mfa"])
        claims.update(changes);return jwt.encode(claims,f.key,algorithm="RS256",headers={"kid":"review","typ":"JWT"})
    def repository(self,sessions):
        f=self.f
        return MetadataReviewerRepository(lambda:next(sessions),f.actions,expected_server=IPv4Address("10.42.0.2"),
            client_dn="/CN=customer_strategy_metadata_review_service",issuer_dn="/CN=synthetic-client-ca",issuer=ISSUER,keys=f.keys,
            bindings=self.bindings,mfa_acr={"2"},enabled=True,clock=lambda:f.now,native_binding=self.binding)
    def test_initial_auth_only_then_explicit_action_then_native_step_up(self):
        f=self.f;initial_nonce="i"*48;initial_calls=[]
        verifier=ReviewerNativeIdentityVerifier(binding=self.binding,keys=f.keys,
            redeem_nonce=lambda purpose,nonce:initial_calls.append((purpose,nonce)) or True,clock=lambda:f.now)
        identity=verifier.verify(self.token(initial_nonce),purpose=INITIAL_AUTH,expected_nonce=initial_nonce)
        self.assertEqual(initial_calls,[(INITIAL_AUTH,initial_nonce)]);self.assertIsNotNone(identity)
        self.assertIsNone(f.actions.load(f.challenge))
        read,post,review=(mock.SyntheticDB(f.stored) for _ in range(3))
        repo=self.repository(iter((read,post,review)));self.assertEqual(repo.native_review_policy_sha,self.policy)
        ui=NativeMetadataReviewUI(repo,enabled=True)
        form=ui.get_decision(path=DECISION_PATH,identity=identity,server_nonce=f.nonce)
        self.assertEqual(form.state,"AWAIT_EXPLICIT_ACTION")
        import re
        state=re.search(r'name="state_token" value="([^"]+)"',form.html)[1]
        csrf=re.search(r'name="csrf_token" value="([^"]+)"',form.html)[1]
        self.assertEqual(ui.post_decision(path=DECISION_PATH,identity=identity,server_nonce=f.nonce,
            form={"state_token":state,"csrf_token":csrf,"choice":APPROVE}).state,"STEP_UP_REQUIRED")
        self.assertEqual(post.committed,[])
        result=ui.complete_step_up(path=CALLBACK_PATH,token=self.token(f.nonce),server_nonce=f.nonce)
        self.assertEqual(result.state,"METADATA_REVIEW_COMMITTED");self.assertEqual(len(review.committed),1)
    def test_native_exact_pwd_mfa_and_no_authority_claim(self):
        f=self.f;form=f.open();self.assertTrue(f.submit(form))
        for token in (self.token(f.nonce,amr=["mfa"]),self.token(f.nonce,metadata_decision="approve"),self.token(f.nonce,aud="other"),self.token("i"*48)):
            db=mock.SyntheticDB(f.stored)
            result=self.repository(iter((db,))).review(token=token,expected_nonce=f.nonce)
            self.assertEqual(result.state,"HOLD_DENIED");self.assertEqual(db.committed,[])
if __name__=="__main__":unittest.main()
