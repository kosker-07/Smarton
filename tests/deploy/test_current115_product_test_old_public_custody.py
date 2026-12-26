"""Unit/source-only public-custody comparison; all actual inputs mocked."""
import time,unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from contextlib import ExitStack
from unittest.mock import patch
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy import current115_product_test_old_public_custody as m
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,job_key
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts

class Cases(unittest.TestCase):
    def setUp(self):
        _,_,self.binding,_,_=fixture();self.now=int(time.time());self.deadline=(self.now+300)*1000000
        self.publics={name:bytes([i])*32 for i,name in enumerate(m.NAMES,1)}
        self.kp={name+"_public_sha":m.digest(raw) for name,raw in self.publics.items()}
        self.kp["instruction_sha"]="1"*64
        self.fingerprints=m.public_fingerprints(self.publics,self.kp)
        self.old=m.OldPublicCustodyObservation(self.binding.digest,self.binding.record()["scratch_identity_commitment_sha"],"1"*64,"2"*64,"3"*64,"4"*64,"5"*64,self.fingerprints)
        self.phase=PhaseOne("6"*64,self.binding.digest,job_key(self.binding.record()["request_key"],"A01"),self.deadline)
        self.initial=(("pg_hba.conf","7"*64),);self.ident="8"*64;self.baseline="9"*64;self.catalogue="a"*64
        retirement=m.digest(m.canonical(dict(purpose=m.RETIREMENT_PURPOSE,binding_sha=self.binding.digest,phase1_commitment=self.phase.commitment,original_deadline_us=self.deadline,
            phase1_permit_sha=self.old.owner_permission_sha,host_approval_sha=self.old.host_approval_sha,initial_hashes=dict(self.initial),initial_ident_sha=self.ident,
            role_baseline_sha=self.baseline,catalogue_sha=self.catalogue,external_custody_absent=True,execution_authorized=False)))
        retired=PhaseOneRetiredObservation(self.phase,self.old.owner_permission_sha,retirement)
        self.facts=RetiredPhaseOneFacts(retired,self.initial,self.ident,self.baseline,self.catalogue,(1,2,3,4),(5,6),(),(),(),(),("","","","",self.old.actor_decision_sha))
    def test_all_three_public_fingerprints_and_fresh_keys(self):
        self.assertEqual(tuple(x[0] for x in self.fingerprints),m.NAMES)
        self.assertEqual(len({x[1] for x in self.fingerprints}),3)
        self.assertEqual(len({x[2] for x in self.fingerprints}),3)
        for raw in self.publics.values():
            with self.assertRaises(ValueError):m.require_new_public_disjoint(self.old,raw)
        self.assertEqual(m.require_new_public_disjoint(self.old,b"z"*32),m._fingerprint(b"z"*32))
        for bad,kp in ((self.publics|{"authorizer":self.publics["policy"]},self.kp),
                       (self.publics,self.kp|{"signer_public_sha":"0"*64}),
                       ({"policy":b"x"*32},self.kp)):
            with self.assertRaises(ValueError):m.public_fingerprints(bad,kp)
    def test_exact_historical_link_not_retirement_proof(self):
        self.assertEqual(m.exact_retired_metadata(self.old,self.facts,binding=self.binding,now=self.now),self.phase)
        for bad in (replace(self.old,binding_sha="0"*64),replace(self.old,scratch_sha="0"*64),
                    replace(self.old,actor_decision_sha="0"*64),replace(self.old,owner_permission_sha="0"*64),
                    replace(self.old,host_approval_sha="0"*64),replace(self.old,execution_authorized=True)):
            with self.assertRaises(ValueError):m.exact_retired_metadata(bad,self.facts,binding=self.binding,now=self.now)
        with self.assertRaises(ValueError):m.exact_retired_metadata(self.old,self.facts,binding=self.binding,now=self.deadline//1000000)
        with self.assertRaises(ValueError):m.exact_retired_metadata(self.old,replace(self.facts,catalogue_sha="0"*64),binding=self.binding,now=self.now)
    def test_hard_hold_and_exact_issued_inventory(self):
        with patch.object(m,"_scope_work",side_effect=AssertionError("actual read")),patch.object(m,"_revalidate",side_effect=AssertionError("actual revalidation")):
            with self.assertRaises(ValueError):m.capture_before_retirement(None)
            with self.assertRaises(ValueError):m.confirm_retired_current(s=None,binding=None,scratch=None,runtime=None,old=None,facts=None)
        p=Path("/synthetic")
        with patch.object(m.issuer,"_directory",return_value=p),patch.object(m.os,"listdir",return_value=list(m.ISSUED)),patch.object(m.os.path,"lexists",return_value=False):
            self.assertEqual(m._issued_inventory(),p)
        for inventory in ((m.ISSUED|{"policy-private.key"}),(m.ISSUED-{"policy.sig"}),(m.ISSUED|{"unexpected"})):
            with patch.object(m.issuer,"_directory",return_value=p),patch.object(m.os,"listdir",return_value=list(inventory)),patch.object(m.os.path,"lexists",return_value=False):
                with self.assertRaises(ValueError):m._issued_inventory()
    def test_mocked_capture_requires_actual_chain_markers_only_public_files(self):
        # Source flow only: no private keys, real credentials, host or PG.
        work=Path("/synthetic");actor_name="synthetic-independent";decision=b"candidate";policy=b"policy";owner=b"owner";host=b"host"
        actor_sha=m.digest(decision);policy_sha=m.digest(policy);owner_sha=m.digest(owner);host_sha=m.digest(host)
        end=self.now+90
        live=SimpleNamespace(binding=self.binding,scratch={},session_digest=b"x"*32,
            owner=SimpleNamespace(approval=work/"owner-current-approval.json",signature=work/"owner-current-approval.sig",public=work/"owner-current-public.key",approval_sha=owner_sha,public_sha=self.kp["signer_public_sha"],authorizer=actor_name),
            host=SimpleNamespace(approval=work/"continued-host-approval.json",signature=work/"continued-host-approval.sig",approval_sha=host_sha,public_sha=self.kp["signer_public_sha"],authorizer=actor_name),
            phase_pki=SimpleNamespace(client_policy={}))
        instruction=dict(operator_actor=actor_name,expires_at=end)
        old_files={name+"-public.key":raw for name,raw in self.publics.items()}
        old_files.update({"policy-issue-once":actor_sha.encode(),"policy.json":policy,"policy.sig":b"p"*64})
        work_files={"independent-owner-current-candidate.json":decision,"independent-owner-current-decision.json":decision,
            "independent-owner-current-decision.sig":b"d"*64,"independent-owner-current-authorizer-public.key":self.publics["authorizer"],
            "independent-owner-current-authorize-once":actor_sha.encode(),"owner-current-sign-once":actor_sha.encode(),"owner-current-host-sign-once":actor_sha.encode(),
            "independent-external-policy-used":policy_sha.encode(),"owner-current-approval.json":owner,"owner-current-approval.sig":b"o"*64,
            "owner-current-public.key":self.publics["signer"],"continued-host-approval.json":host,"continued-host-approval.sig":b"h"*64}
        with ExitStack() as st:
            def mocked(target,key,**kw):return st.enter_context(patch.object(target,key,**kw))
            mocked(m,"operational_gate");mocked(m,"_scope_work",return_value=work);mocked(m,"_issued_inventory",return_value=work)
            mocked(m.issuer,"read_prepared_key_policy",return_value=(instruction,self.kp))
            old_read=mocked(m.issuer,"_read",side_effect=lambda n,limit:old_files[n])
            work_read=mocked(m,"protected_read",side_effect=lambda p,limit:work_files[p.name])
            actor=mocked(m,"verify_actor_authorization",return_value=SimpleNamespace(record=lambda:dict(independent_authorizer_actor=actor_name,expires_at=end)))
            policy_check=mocked(m,"verify_external_policy",return_value=dict(independent_authorizer_actor=actor_name,expires_at=end))
            mocked(m,"_permission_bytes",return_value=owner)
            owner_check=mocked(m,"verify_owner_current_permission",return_value=SimpleNamespace(execution_authorized=False,approval_sha=owner_sha,expires_at=end))
            host_check=mocked(m,"verify_host_approval",return_value=SimpleNamespace(sha=host_sha,record=lambda:dict(expires_at=end)))
            mocked(m,"sha_scratch",return_value=self.binding.record()["scratch_identity_commitment_sha"])
            got=m.capture_before_retirement(live)
            self.assertFalse(got.execution_authorized);self.assertEqual(got.fingerprints,self.fingerprints)
            self.assertEqual((got.policy_sha,got.actor_decision_sha,got.owner_permission_sha,got.host_approval_sha),(policy_sha,actor_sha,owner_sha,host_sha))
            for f in (actor,policy_check,owner_check,host_check):f.assert_called_once()
            self.assertTrue(all("private" not in x.args[0] for x in old_read.call_args_list))
            self.assertTrue(all("private" not in x.args[0].name for x in work_read.call_args_list))
            work_files["owner-current-host-sign-once"]=b"wrong"
            with self.assertRaises(ValueError):m.capture_before_retirement(live)
            actor.assert_called_once()
if __name__=="__main__":unittest.main(verbosity=2)
