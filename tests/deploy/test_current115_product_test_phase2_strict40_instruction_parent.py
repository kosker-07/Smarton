"""Strict40 instruction parent duplicate/read diagnostic source mocks only."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_observer as m

class Strict40InstructionParentTest(unittest.TestCase):
    def test_actual_typed_return_only_after_existing_recheck(self):
        phase=object()
        controller=m.PreliminaryObserverController(None,SimpleNamespace(fds=(7,8)),9,10,11,None,3,phase)
        before=m.provenance.BeforeInstructionObservation(None,phase,None,SimpleNamespace(expires_at=200),b"scope","a"*64)
        from tests.deploy.current115_product_test_phase2_dual_topology_observer import DualTopologyObservation,ISSUER_ONLY
        expected=DualTopologyObservation(ISSUER_ONLY,phase,before.issuer,"token",())
        args=dict(s=None,binding=None,scratch=None,runtime=None,context=None,prepared=None,native=None,expected=expected)
        with patch.object(m,"gate"),patch.object(m,"_parent_scope") as scope,patch.object(m.common,"_same_started") as same,patch.object(m,"verify_preliminary_retired_current") as duplicate,patch.object(m.provenance,"observe_before_instruction",side_effect=[before,before]) as observe,patch.object(m,"_parent_stage") as stage:
            self.assertIs(m.advance_preliminary_instruction(controller,**args),before)
            self.assertEqual(observe.call_count,2);self.assertEqual(scope.call_count,4);self.assertEqual(same.call_count,2)
            self.assertTrue(all(call.args[:2]==(controller.budget,phase) for call in same.call_args_list))
            duplicate.assert_not_called();stage.assert_called_once_with(controller,3,fresh_until=200)
        changed=m.provenance.BeforeInstructionObservation(None,phase,None,SimpleNamespace(expires_at=201),b"scope","a"*64)
        with patch.object(m,"gate"),patch.object(m,"_parent_scope"),patch.object(m.common,"_same_started"),patch.object(m.provenance,"observe_before_instruction",side_effect=[before,changed]),patch.object(m,"_parent_stage"):
            with self.assertRaises(ValueError):m.advance_preliminary_instruction(controller,**args)
        wrong=m.provenance.BeforeInstructionObservation(None,object(),None,SimpleNamespace(expires_at=200),b"scope","a"*64)
        with patch.object(m,"gate"),patch.object(m,"_parent_scope"),patch.object(m.common,"_same_started"),patch.object(m.provenance,"observe_before_instruction",return_value=wrong),patch.object(m,"_parent_stage") as stage:
            with self.assertRaises(ValueError):m.advance_preliminary_instruction(controller,**args)
            stage.assert_not_called()

        wrong_expected=DualTopologyObservation(ISSUER_ONLY,phase,object(),"token",())
        other=dict(args,expected=wrong_expected)
        with patch.object(m,"gate"),patch.object(m,"_parent_scope"),patch.object(m.common,"_same_started"),patch.object(m.provenance,"observe_before_instruction",return_value=before),patch.object(m,"_parent_stage") as stage:
            with self.assertRaises(ValueError):m.advance_preliminary_instruction(controller,**other)
            stage.assert_not_called()

    def test_fixed_ack_checkpoint_and_original_error(self):
        def fail(*args):
            m._instruction_ack_checkpoint("ready")
            raise ValueError("mock private error")
        with patch.object(m,"_exchange_frame",side_effect=fail) as exchange,patch.object(m,"_report_instruction_ack_hold") as report:
            with self.assertRaisesRegex(ValueError,"mock private error"):
                m._instruction_ack_frame(None,3,None,40,200,None,None)
            exchange.assert_called_once_with(None,3,m.ACK[3],None,40,False)
            self.assertEqual(report.call_args.args[0],"ready")
        self.assertFalse(m._INSTRUCTION_ACK_ACTIVE)
    def test_remaining_snapshot_never_changes_deadline(self):
        b=m.common.ObserverBudget(300000000,201000000000)
        with patch.object(m.common,"_clock",return_value=(100000000,1000000000)):
            self.assertEqual(m._instruction_remaining_snapshot(b,41,125),dict(outer_remaining_ms=200000,stage_remaining_ms=40000,fresh_remaining_ms=25000))
        with patch.object(m.common,"_clock",side_effect=OSError("mock")):
            self.assertIsNone(m._instruction_remaining_snapshot(b,41,125))

if __name__=="__main__":unittest.main()
