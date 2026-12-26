"""Focused dormant strict40 observer entry tests, no actual old/current/native read."""
import unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_preliminary_child_observers as m
from tests.deploy import current115_product_test_phase2_preliminary_observer as controller
from tests.deploy import current115_product_test_phase2_strict40_native_observation as native

class PreliminaryChildObserverTest(unittest.TestCase):
    def test_gate_before_any_actual_projection(self):
        with patch.object(m,"_resolve_work") as work,patch.object(m,"protected_read") as read,patch.object(m,"_observe_retired") as retired:
            for call in (lambda:m.observe_preliminary_old_public(3),lambda:m.observe_preliminary_start_current(3,None),lambda:m.observe_preliminary_old_native_live(3,None),lambda:m.verify_preliminary_child_retired_current(3,None),lambda:m.verify_preliminary_child_current_again(3,None),lambda:m.observe_preliminary_independent_issuer(3,None),lambda:m.observe_preliminary_stopped_reviewer(3,None)):
                with self.assertRaises(ValueError):call()
            work.assert_not_called();read.assert_not_called();retired.assert_not_called()
    def test_origin_is_only_strict40_profile(self):
        with patch.object(m,"gate"),patch.object(controller,"require_preliminary_child_origin") as origin:
            m._origin((2,3,4),3)
            origin.assert_called_once_with(stages=(2,3,4),work_fd=3)
    def test_current_requires_exact_repeat_not_input_shape(self):
        # Mocked exact projection only; not actual state or authorization.
        prior=m.ChildRetirementObservation(None,None,"a"*64,"b"*64,"c"*64)
        changed=m.ChildRetirementObservation(None,None,"a"*64,"b"*64,"d"*64)
        with patch.object(m,"_origin") as origin,patch.object(m,"_observe_retired",return_value=prior) as actual:
            self.assertIs(m.verify_preliminary_child_current_again(3,prior),prior)
            origin.assert_called_once_with((2,3,4),3);actual.assert_called_once_with(3,prior.pre)
        with patch.object(m,"_origin"),patch.object(m,"_observe_retired",return_value=changed):
            with self.assertRaises(ValueError):m.verify_preliminary_child_current_again(3,prior)
    def test_native_read_not_attempted_after_current_failure(self):
        # Issuer inner actual scope must still refuse before locator/issuer;
        # stopped reader retains its separate outer check unchanged.
        with patch.object(m,"_origin"),patch.object(native,"_child_gate"),patch.object(m,"verify_preliminary_child_current_again",side_effect=ValueError("mock current mismatch")),patch.object(native,"_read_locator") as locator,patch.object(native,"_observe_independent_issuer_public") as issuer,patch.object(native,"observe_independent_stopped_reviewer") as stopped:
            prior=m.ChildRetirementObservation(None,None,"a"*64,"b"*64,"c"*64)
            with self.assertRaises(ValueError):m.observe_preliminary_independent_issuer(3,prior)
            with self.assertRaises(ValueError):m.observe_preliminary_stopped_reviewer(3,None)
            locator.assert_not_called();issuer.assert_not_called();stopped.assert_not_called()

    def _mock_locator(self):
        locator=Mock()
        locator.record.return_value=dict(native_token="a"*12,native_work_dev=1,native_work_ino=2,operator_policy_sha="a"*64,approval_sha="b"*64,native_key_policy_sha="c"*64,reviewer_ui_ca_sha="d"*64,reviewer_ui_cert_sha="e"*64,original_deadline_us=200000000)
        return locator

    def test_issuer_outer_reuses_two_actual_inner_current_checks(self):
        from dataclasses import replace
        from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation
        actual=replace(NativeIssuerObservation(*([None]*20)),expires_at=100)
        prior=m.ChildRetirementObservation(None,None,"a"*64,"b"*64,"c"*64);locator=self._mock_locator()
        with patch.object(m,"_origin") as origin,patch.object(m,"verify_preliminary_child_current_again") as outer,patch.object(native,"_child_gate"),patch.object(native,"_child_current",return_value=prior) as inner,patch.object(native,"_read_locator",return_value=locator) as loc,patch.object(native,"_native_work",return_value=object()),patch.object(native,"_observe_independent_issuer_public",return_value=actual):
            result=m.observe_preliminary_independent_issuer(3,prior)
            self.assertIs(result.current,prior);self.assertIs(result.issuer,actual);self.assertFalse(result.execution_authorized)
            self.assertEqual(origin.call_count,2);self.assertEqual(inner.call_count,2);self.assertEqual(loc.call_count,2);outer.assert_not_called()
        with patch.object(m,"_origin"),patch.object(native,"observe_independent_issuer",return_value=native.IndependentIssuerCurrentObservation(prior,replace(actual,execution_authorized=True))):
            with self.assertRaises(ValueError):m.observe_preliminary_independent_issuer(3,prior)

    def test_measured_inherited_signed_business_union(self):
        # Metadata-only copy of strict37 measured predicate; no Docker read.
        token="a"*12;business_token="b"*12;work=m.OwnedWork(3,m.Path("/tmp/smarton-product-business-"+business_token),(1,2))
        def peer(suffix,digit):
            return dict(name=work.path.name+suffix,container_id=digit*64,image_id="sha256:"+digit*64)
        customer=peer("-customer","1");start=peer("-start-client","2");a01=peer("-a01-client","3")
        h=dict(scratch_token=business_token,peers=dict(customer=customer,start=start,a01=a01))
        a=dict(customer_container_id=customer["container_id"],customer_image_id=customer["image_id"],reviewer_container_id="4"*64,reviewer_image_id="sha256:"+"4"*64)
        expected,business=m._expected_old_native_resources(work,token,a,h)
        self.assertEqual(set(business),{work.path.name+x for x in ("-customer","-reviewer","-start-client","-a01-client")})
        self.assertTrue({("container",name) for name in business}<=expected)
        self.assertNotIn(("container",work.path.name+"-runtime"),expected)
        items={("container",name):{"Name":"/"+name,"Id":cid,"Image":image,"Config":{"Labels":{m.LABEL:token,m.BUSINESS_LABEL:business_token}}} for name,(cid,image) in business.items()}
        self.assertIs(m._verify_inherited_business_resources(items,business,token,business_token),True)
        name=work.path.name+"-reviewer"
        for key,value in (("Id","f"*64),("Image","sha256:"+"f"*64),("Name","/wrong")):
            original=items[("container",name)][key];items[("container",name)][key]=value
            with self.assertRaises(ValueError):m._verify_inherited_business_resources(items,business,token,business_token)
            items[("container",name)][key]=original
        for label in (m.LABEL,m.BUSINESS_LABEL):
            actual=items[("container",name)]["Config"]["Labels"];original=actual[label];actual[label]="c"*12
            with self.assertRaises(ValueError):m._verify_inherited_business_resources(items,business,token,business_token)
            actual[label]=original
        a["customer_container_id"]="f"*64
        with self.assertRaises(ValueError):m._expected_old_native_resources(work,token,a,h)

    def test_issuer_outer_refuses_changed_inner_current(self):
        from dataclasses import replace
        from internal.runtime.current115_product_test_native_identity import Hold
        from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation
        actual=replace(NativeIssuerObservation(*([None]*20)),expires_at=100)
        prior=m.ChildRetirementObservation(None,None,"a"*64,"b"*64,"c"*64)
        with patch.object(m,"_origin"),patch.object(native,"_child_gate"),patch.object(native,"_child_current",side_effect=[prior,replace(prior,retirement_sha="d"*64)]),patch.object(native,"_read_locator",return_value=self._mock_locator()),patch.object(native,"_native_work",return_value=object()),patch.object(native,"_observe_independent_issuer_public",return_value=actual):
            with self.assertRaises(Hold):m.observe_preliminary_independent_issuer(3,prior)

if __name__=="__main__":unittest.main()
