"""Pure preliminary identity-custody metadata; no keys generated/signed."""
import time,unittest
from dataclasses import replace
from uuid import uuid4
from unittest.mock import patch
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,public_fingerprints,require_new_public_disjoint
from tests.deploy.current115_product_test_post_start_a01 import job_key
from tests.deploy import current115_product_test_post_start_a01_identity_custody as m

def h(label):return m.digest(label.encode("ascii"))

class Cases(unittest.TestCase):
    def setUp(self):
        _,_,b,_,_=fixture();v=b.record();self.now=int(time.time());self.recipe=h("reviewed-recipe")
        self.intent_record=dict(purpose=m.INTENT_PURPOSE,action=m.native.INSTRUCTION_ACTION,reviewed_recipe_sha=self.recipe,
            independent_authorizer_actor=m.OPERATOR,tenant="product-test-tenant",expires_at=self.now+400,fixture_only=True,identity_only=True,
            **{k:False for k in m.FALSE_FLAGS})
        self.intent=self.parse_intent()
        oldpubs={n:bytes([i])*32 for i,n in enumerate(("policy","authorizer","signer"),1)}
        oldfp=public_fingerprints(oldpubs,{n+"_public_sha":m.digest(p) for n,p in oldpubs.items()})
        self.old=OldPublicCustodyObservation(b.digest,v["scratch_identity_commitment_sha"],h("old-intent"),h("old-policy"),
            h("old-decision"),h("old-permit"),h("old-host"),oldfp)
        self.public=b"p"*32;pub,spki=require_new_public_disjoint(self.old,self.public)
        self.common=dict(binding_sha=b.digest,scratch_sha=v["scratch_identity_commitment_sha"],phase1_commitment=h("phase1"),retirement_sha=h("retirement"),
            phase1_permit_sha=self.old.owner_permission_sha,original_deadline_us=(self.now+450)*1000000,a01_job=job_key(v["request_key"],"A01"),
            generation=0,tenant=v["tenant"],actor_map=v["actors"],reviewer_actor=v["actors"]["metadata_reviewer_actor"],external_sub=str(uuid4()),
            fresh_identity_approval_sha=h("fresh-approval"),fresh_native_key_policy_sha=h("fresh-native-policy"),fresh_reviewer_policy_sha=h("fresh-reviewer-policy"),
            issuer=m.native.ISSUER,audience=m.native.AUDIENCE)
        self.scope_commitment=m.scope_reference_sha(self.common)
        self.kp=dict(purpose=m.KEY_PURPOSE,intent_sha=self.intent.intent_sha,reviewed_recipe_sha=self.recipe,scope_commitment_sha=self.scope_commitment,
            old_public_inventory_sha=m.digest(m.canonical(self.old.fingerprints)),public_sha=pub,public_spki_sha=spki,expires_at=self.now+115)
        self.key_raw=m.canonical(self.kp);self.key_pin=(m.digest(self.key_raw)+"\n").encode("ascii")
        self.prepare=m._burn(m.PREPARE_BURN_PURPOSE,intent=self.intent,scope_sha=self.scope_commitment)
        self.ins=dict(purpose=m.native.INSTRUCTION_PURPOSE,action=m.native.INSTRUCTION_ACTION,public_sha=pub,**self.common,
            independent_authorizer_actor=m.OPERATOR,expires_at=self.now+105,fixture_only=True,identity_only=True,**{k:False for k in m.FALSE_FLAGS})
        self.ins_raw=m.canonical(self.ins);self.ins_sha=m.digest(self.ins_raw);self.ins_sig=b"i"*64 # dummy metadata, NOT a signature
        self.ins_marker=m._burn(m.INSTRUCTION_BURN_PURPOSE,intent=self.intent,scope_sha=self.scope_commitment,identity_instruction_sha=self.ins_sha,public_sha=pub)
        self.scope=dict(purpose=m.native.PURPOSE,identity_instruction_sha=self.ins_sha,public_sha=pub,**self.common,independent_authorizer_actor=m.OPERATOR,
            ui_network_id=h("ui-network"),ui_cidr="10.1.2.0/28",reviewer_ip="10.1.2.12",reviewer_app_id=h("stopped-app"),
            reviewer_image_id="sha256:"+h("reviewer-image"),reviewer_ui_ca_sha=h("reviewer-ca"),reviewer_ui_cert_sha=h("reviewer-cert"),
            expires_at=self.now+90,fixture_only=True,identity_only=True,**{k:False for k in m.FALSE_FLAGS})
        self.scope_raw=m.canonical(self.scope);self.scope_sha=m.digest(self.scope_raw);self.scope_sig=b"s"*64 # dummy only
        self.scope_marker=m._burn(m.SCOPE_BURN_PURPOSE,intent=self.intent,scope_sha=self.scope_commitment,
            identity_instruction_sha=self.ins_sha,reviewer_scope_sha=self.scope_sha,public_sha=pub)
        self.complete=m._burn(m.COMPLETE_PURPOSE,intent=self.intent,scope_sha=self.scope_commitment,identity_instruction_sha=self.ins_sha,
            identity_instruction_signature_sha=m.digest(self.ins_sig),reviewer_scope_sha=self.scope_sha,reviewer_scope_signature_sha=m.digest(self.scope_sig),public_sha=pub)
    def parse_intent(self,record=None,**override):
        raw=m.canonical(self.intent_record if record is None else record)
        return m.validate_intent(raw,**(dict(expected_intent_sha=m.digest(raw),expected_recipe_sha=self.recipe,now=self.now)|override))
    def inventory(self,names,**override):
        kwargs=dict(names=names,intent=self.intent,prepare_marker=self.prepare,key_policy_raw=self.key_raw,key_pin=self.key_pin,public=self.public,
            old=self.old,expected_scope_sha=self.scope_commitment,now=self.now)
        if names in (m.INSTRUCTION_ISSUED,m.SCOPE_SEALED):
            kwargs.update(instruction_raw=self.ins_raw,instruction_signature=self.ins_sig,instruction_marker=self.ins_marker)
        if names==m.SCOPE_SEALED:
            kwargs.update(scope_raw=self.scope_raw,scope_signature=self.scope_sig,scope_marker=self.scope_marker,complete_pin=self.complete)
        return m.validate_inventory(**(kwargs|override))
    def test_exact_intent_no_authority_and_fd_hold(self):
        self.assertFalse(self.intent.execution_authorized)
        for k,v in (("purpose","other"),("action","APPROVE_A01"),("reviewed_recipe_sha",h("other-recipe")),
             ("independent_authorizer_actor","synthetic-independent-product-test-fixture-authorizer"),("expires_at",self.now),
             ("expires_at",self.now+901),("roles",["customer_strategy_starter"]),("owner_cap_micro",50000),
             *[(k,True) for k in m.FALSE_FLAGS]):
            with self.subTest(field=k):
                with self.assertRaises(ValueError):self.parse_intent(self.intent_record|{k:v})
        with patch.object(m,"_read_fd",side_effect=AssertionError("actual FD read")):
            with self.assertRaises(ValueError):m.intent_from_fd(None,expected_intent_sha=self.intent.intent_sha,expected_recipe_sha=self.recipe,now=self.now)
    def test_inventory_exact_adjacent_and_no_replay(self):
        before=self.inventory(m.PREPARED);issued=self.inventory(m.INSTRUCTION_ISSUED);sealed=self.inventory(m.SCOPE_SEALED)
        self.assertEqual((before.stage,issued.stage,sealed.stage),("PREPARED","INSTRUCTION_ISSUED","SCOPE_SEALED"))
        self.assertFalse(sealed.execution_authorized);self.assertNotIn("identity-private.key",m.SCOPE_SEALED)
        self.assertEqual(m.validate_transition(before,issued),issued);self.assertEqual(m.validate_transition(issued,sealed),sealed)
        m.require_unattempted(names=frozenset(),prepare_marker=None)
        for a,b in ((before,before),(issued,issued),(sealed,sealed),(before,sealed),(sealed,issued),
                    (issued,replace(sealed,instruction_sha=h("changed-instruction"))),
                    (before,replace(issued,scope_commitment_sha=h("changed-scope"))),
                    (issued,replace(sealed,scope_signature_sha=None))):
            with self.assertRaises(ValueError):m.validate_transition(a,b)
        with self.assertRaises(ValueError):m.require_unattempted(names=frozenset(),prepare_marker=self.prepare)
        with self.assertRaises(ValueError):m.require_unattempted(names=m.PREPARED,prepare_marker=None)
    def test_burn_partial_and_exact_inventory_denied(self):
        for names in (m.PREPARED|{"instruction-attempt-once"},m.INSTRUCTION_ISSUED|{"scope-attempt-once"},
                      m.SCOPE_SEALED|{"identity-private.key"},m.SCOPE_SEALED-{"complete.pin"},m.PREPARED|{"unexpected"}):
            with self.assertRaises(ValueError):self.inventory(names)
        for names,kw in ((m.PREPARED,dict(prepare_marker=None)),(m.PREPARED,dict(instruction_marker=self.ins_marker)),
                         (m.INSTRUCTION_ISSUED,dict(instruction_signature=None)),(m.INSTRUCTION_ISSUED,dict(instruction_marker=b"bad")),
                         (m.SCOPE_SEALED,dict(scope_signature=None)),(m.SCOPE_SEALED,dict(scope_marker=b"wrong")),
                         (m.SCOPE_SEALED,dict(complete_pin=None)),(m.SCOPE_SEALED,dict(complete_pin=b"wrong"))):
            with self.assertRaises(ValueError):self.inventory(names,**kw)
    def test_native_exact_schemas_key_disjoint_and_identity_only(self):
        self.assertEqual(m.native.INSTRUCTION_FIELDS,set(self.ins))
        self.assertEqual(m.native.FIELDS,set(self.scope))
        self.assertNotEqual(m.native.INSTRUCTION_DOMAIN,m.native.DOMAIN)
        for bad in (dict(public=b"\1"*32),dict(key_pin=b"bad"),dict(expected_scope_sha=h("other-current-scope")),
                    dict(now=self.kp["expires_at"])):
            with self.assertRaises(ValueError):self.inventory(m.PREPARED,**bad)
        for k,v in (("purpose","general-A01"),("roles",["a01_hold_writer"]),("owner_cap_micro",50000),("identity_only",False),
                    ("reviewer_consent",True),("provider_authorized",True),("claim_authorized",True),("generation",1),("expires_at",self.now+116)):
            with self.assertRaises(ValueError):self.inventory(m.INSTRUCTION_ISSUED,instruction_raw=m.canonical(self.ins|{k:v}))
        for k,v in (("identity_instruction_sha",h("other-prelim")),("reviewer_app_id","bad"),("retirement_sha",h("other-retirement")),
                    ("execution_authorized",True),("expires_at",self.now+106)):
            with self.assertRaises(ValueError):self.inventory(m.SCOPE_SEALED,scope_raw=m.canonical(self.scope|{k:v}))
if __name__=="__main__":unittest.main(verbosity=2)
