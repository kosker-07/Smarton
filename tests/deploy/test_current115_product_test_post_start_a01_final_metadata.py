"""Pure synthetic final comparison tests: never actual native identity."""
import copy,time,unittest
from dataclasses import replace
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,public_fingerprints,require_new_public_disjoint,RETIREMENT_PURPOSE
from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_post_start_a01 import verify_phase1,STAGES,actor_rows,job_key
from tests.deploy.current115_product_test_post_start_a01_identity import FreshPolicyMetadata
from tests.deploy.current115_product_test_reviewer_native import InitialIdentityObservation
from tests.deploy import current115_product_test_post_start_a01_final_metadata as m

def h(label):return m.digest(label.encode("ascii"))

class Cases(unittest.TestCase):
    def setUp(self):
        _,_,self.binding,_,_=fixture()
        b=self.binding.record();a=b["actors"];k=b["request_key"];self.now=int(time.time());self.deadline=(self.now+450)*1000000
        self.rows=dict(run=[a["operator_actor"],1,240,(self.now-50)*1000000,self.deadline],jobs=[],
            request_until=self.deadline+1000000,grant=[True,self.deadline],policy=[1,240,a["owner_actor"],self.deadline+1000000],
            limit=[1,1,1,a["owner_actor"],self.deadline],principals=[["POLICY",a["owner_actor"],True],["START",a["operator_actor"],True]],
            actors=actor_rows(self.binding),counts=[1,1,5,5,0,0,0,0,0,0,0,0,0])
        for stage in STAGES:
            pred={"A02":"A01","A14":"A13"}.get(stage)
            self.rows["jobs"].append([stage,job_key(k,stage),"PLANNED",0,0,None,None,None,True,self.deadline,
                job_key(k,pred) if pred else None])
        self.phase=verify_phase1(self.rows,binding=self.binding,now=self.now,expected_deadline_us=self.deadline)
        pubs={n:bytes([i])*32 for i,n in enumerate(("policy","authorizer","signer"),1)}
        fp=public_fingerprints(pubs,{n+"_public_sha":m.digest(p) for n,p in pubs.items()})
        self.old=OldPublicCustodyObservation(self.binding.digest,b["scratch_identity_commitment_sha"],h("old-intent"),h("old-policy"),h("old-decision"),h("old-permit"),h("old-host"),fp)
        initial=(("pg_hba.conf",h("hba")),);ident=h("ident");baseline=h("baseline");catalogue=h("catalogue")
        retirement=m.digest(m.canonical(dict(purpose=RETIREMENT_PURPOSE,binding_sha=self.binding.digest,phase1_commitment=self.phase.commitment,original_deadline_us=self.deadline,
            phase1_permit_sha=self.old.owner_permission_sha,host_approval_sha=self.old.host_approval_sha,initial_hashes=dict(initial),initial_ident_sha=ident,
            role_baseline_sha=baseline,catalogue_sha=catalogue,external_custody_absent=True,execution_authorized=False)))
        self.facts=RetiredPhaseOneFacts(PhaseOneRetiredObservation(self.phase,self.old.owner_permission_sha,retirement),
            initial,ident,baseline,catalogue,(1,2,3,4),(5,6),(),(),(),(),("","","","",self.old.actor_decision_sha))
        self.fresh=FreshPolicyMetadata(h("fresh-reviewer-policy"),a["metadata_reviewer_actor"],str(uuid4()),self.now+100)
        self.preliminary=b"p"*32;pr,ps=require_new_public_disjoint(self.old,self.preliminary)
        self.reference=dict(identity_instruction_sha=h("prelim-instruction"),identity_scope_sha=h("prelim-scope"),identity_public_sha=pr,identity_public_spki_sha=ps,
            binding_sha=self.binding.digest,scratch_sha=b["scratch_identity_commitment_sha"],phase1_commitment=self.phase.commitment,retirement_sha=retirement,
            phase1_permit_sha=self.old.owner_permission_sha,original_deadline_us=self.deadline,a01_job=self.phase.a01_job,generation=0,tenant=b["tenant"],actor_map=a,
            reviewer_actor=a["metadata_reviewer_actor"],external_sub=self.fresh.external_sub,
            fresh_identity_approval_sha=h("fresh-native-approval"),fresh_native_key_policy_sha=h("fresh-native-keys"),fresh_reviewer_policy_sha=self.fresh.commitment,
            issuer=m.ISSUER,audience=m.AUDIENCE,reviewer_app_id=h("new-app"),reviewer_image_id="sha256:"+h("new-image"),ui_network_id=h("new-network"),
            reviewer_ip="10.25.33.4",app_witness_sha=h("app-reference"),browser_witness_sha=h("browser-reference"),scope_expires_at=self.now+90,observed_at=self.now)
        self.initial=InitialIdentityObservation(self.reference["identity_scope_sha"],self.fresh.commitment,h("session-reference"),h("nonce-reference"),self.now+60)
        # Ephemeral local synthetic signature only, never operational issuance.
        self.key=Ed25519PrivateKey.from_private_bytes(b"j"*32);self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        r,s=require_new_public_disjoint(self.old,self.public)
        ir=m._identity_reference(self.reference,self.initial,binding=self.binding,phase=self.phase,facts=self.facts,old=self.old,
            preliminary_public=self.preliminary,fresh_policy=self.fresh,now=self.now)
        fields=("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha","original_deadline_us","a01_job","generation",
            "tenant","actor_map","reviewer_actor","external_sub","identity_instruction_sha","identity_scope_sha","identity_public_sha","identity_public_spki_sha",
            "fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha")
        self.authorizer="synthetic-independent-final-test"
        self.intent=h("explicit-final-intent");self.recipe=h("reviewed-recipe")
        self.record=dict(purpose=m.PURPOSE,action=m.ACTION,public_sha=r,public_spki_sha=s,old_public_inventory_sha=m.digest(m.canonical(self.old.fingerprints)),
            identity_reference_sha=ir,root_intent_sha=self.intent,recipe_manifest_sha=self.recipe,independent_authorizer_actor=self.authorizer,
            expires_at=self.now+50,fixture_only=True,metadata_only=True,**{k:self.reference[k] for k in fields},**{k:False for k in m.FALSE_FLAGS})
    def verify(self,record=None,**overrides):
        raw=m.canonical(self.record if record is None else record)
        return m.verify_final_metadata(**(dict(raw=raw,signature=self.key.sign(m.DOMAIN+raw),public=self.public,expected_public_sha=m.digest(self.public),expected_instruction_sha=m.digest(raw),
            binding=self.binding,old=self.old,facts=self.facts,current_rows=self.rows,preliminary_public=self.preliminary,reference=self.reference,initial=self.initial,fresh_policy=self.fresh,
            expected_authorizer=self.authorizer,expected_root_intent_sha=self.intent,expected_recipe_manifest_sha=self.recipe,now=self.now)|overrides))
    def test_metadata_only_even_with_matching_synthetic_reference(self):
        result=self.verify();self.assertFalse(result.execution_authorized)
        self.assertEqual(result.identity_reference_sha,self.record["identity_reference_sha"])
        with self.assertRaises(ValueError):m.operational_gate()
    def test_fresh_reference_and_exact_current_history_required(self):
        for kw in (dict(initial=None),dict(fresh_policy=None),dict(reference=None),dict(initial=replace(self.initial,binding_sha=h("other-scope"))),
                   dict(initial=replace(self.initial,policy_sha=h("other-policy"))),dict(initial=replace(self.initial,expires_at=self.now)),
                   dict(initial=replace(self.initial,nonce_sha=self.initial.session_sha)),dict(reference=self.reference|{"browser_witness_sha":h("changed-browser")}),
                   dict(reference=self.reference|{"observed_at":self.now-31}),dict(reference=self.reference|{"generation":1}),
                   dict(reference=self.reference|{"external_sub":self.binding.record()["reviewer_external_sub"]}),dict(reference=self.reference|{"retirement_sha":h("bad-retire")})):
            with self.assertRaises(ValueError):self.verify(**kw)
        for field,index,value in (("run",4,self.deadline+1),("grant",0,False),("counts",9,1)):
            bad=copy.deepcopy(self.rows);bad[field][index]=value
            with self.assertRaises(ValueError):self.verify(current_rows=bad)
    def test_distinct_domain_keys_and_no_capability_flags(self):
        for field,value in (("purpose","identity-only"),("action","OPEN_ONE_NATIVE_REVIEWER_IDENTITY_ONLY"),("generation",1),
             ("original_deadline_us",self.deadline+1),("identity_scope_sha",h("other-scope")),("identity_reference_sha",h("other-witness")),
             ("root_intent_sha",self.old.instruction_sha),("old_public_inventory_sha",h("other-old-keys")),("expires_at",self.now+61),
             ("roles",["role_attempt_runtime"]),("owner_cap_micro",50000),*[(k,True) for k in m.FALSE_FLAGS]):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):self.verify(self.record|{field:value})
        raw=m.canonical(self.record)
        for kw in (dict(signature=self.key.sign(b"SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_INSTRUCTION_SIGNATURE_V1\0"+raw)),
                   dict(public=self.preliminary,expected_public_sha=m.digest(self.preliminary)),
                   dict(public=b"\1"*32,expected_public_sha=m.digest(b"\1"*32)),
                   dict(expected_root_intent_sha=h("wrong-intent")),dict(expected_authorizer=self.binding.record()["actors"]["owner_actor"])):
            with self.assertRaises(ValueError):self.verify(**kw)
if __name__=="__main__":unittest.main(verbosity=2)
