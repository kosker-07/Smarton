"""Dormant evidence-only intent and fixed profile tests; no actual child."""
import unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as m

class FreshEvidenceObserverTest(unittest.TestCase):
    def _intent(self,**changes):
        value=dict(purpose=m.INTENT_PURPOSE,action=m.INTENT_ACTION,observer_actor=m.INTENT_ACTOR,tenant="product-test-tenant",reviewed_recipe_manifest_sha="a"*64,expires_at=900,fixture_only=True,read_only_evidence_only=True,**{k:False for k in m.FALSE_FIELDS})
        value.update(changes);return m.canonical(value)
    def test_old_wall_jump_blocks_ack_transfer_without_mutating_outer(self):
        budget=m.common.ObserverBudget(1000000000,1000000000000,800000000,"x"*64)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,1,101000000,101000000000)
        transfer=m._old_transfer_budget(origin)
        self.assertEqual((transfer.wall_limit_us,transfer.mono_limit_ns),(101000000,101000000000))
        self.assertEqual((transfer.phase1_deadline_us,transfer.phase1_commitment),(budget.phase1_deadline_us,budget.phase1_commitment))
        with patch.object(m.common,"_clock",return_value=(101000000,2000000000)),patch.object(m.common,"_ready") as ready,patch.object(m.os,"write") as write:
            with self.assertRaises(ValueError):m._write_frame(8,m.ACK[1],transfer,40.0)
            ready.assert_not_called();write.assert_not_called()
        self.assertIs(origin.budget,budget);self.assertEqual(budget.wall_limit_us,1000000000)

    def test_passive_first_window_caps_old_both_clocks_and_outer_budget(self):
        from dataclasses import replace
        budget=m.common.ObserverBudget(1000000000,1000000000000)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,0,300000000,300000000000)
        with patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
            self.assertEqual(m._first_old_window_deadline(origin,passive=True),101.0)
            self.assertEqual(m._first_old_window_deadline(origin,passive=False),41.0)
            self.assertEqual(m._first_old_window_deadline(replace(origin,old_expiry_wall_us=31000000),passive=True),31.0)
            self.assertEqual(m._first_old_window_deadline(replace(origin,old_expiry_mono_ns=21000000000),passive=True),21.0)
            self.assertEqual(m._first_old_window_deadline(replace(origin,budget=m.common.ObserverBudget(11000000,11000000000)),passive=True),11.0)
            for changed in (replace(origin,old_expiry_wall_us=1000000),replace(origin,old_expiry_mono_ns=1000000000),replace(origin,old_expiry_wall_us=None)):
                with self.assertRaises(ValueError):m._first_old_window_deadline(changed,passive=True)
            self.assertEqual(origin.old_expiry_mono_ns,300000000000)

    def test_historical_expiry_bound_once_from_actual_capture_shape(self):
        from tests.deploy.current115_product_test_phase2_public_history import PublicHistory
        budget=m.common.ObserverBudget(1000000000,1000000000000)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,0)
        history=PublicHistory(None,1,200,(1,2),(),None,old_public_expiry=101)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
            m._bind_historical_wait_cap(history)
            retained=m._CHILD_ORIGIN
            self.assertEqual((retained.old_expiry_wall_us,retained.old_expiry_mono_ns),(101000000,101000000000))
            with self.assertRaises(ValueError):m._bind_historical_wait_cap(history)
            self.assertIs(m._CHILD_ORIGIN,retained)

    def test_late_first_when_cannot_begin_observation(self):
        budget=m.common.ObserverBudget(1000000000,1000000000000)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,0,101000000,101000000000)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m,"_exchange_frame") as transfer,patch.object(m.common,"_clock",side_effect=[(1000000,1000000000),(101000000,101000000000)]):
            with self.assertRaises(ValueError):m._child_when(1)
            transfer.assert_called_once_with(None,6,m.WHEN[1],m._old_transfer_budget(origin),101.0,False)
            self.assertIs(m._CHILD_ORIGIN,origin)

    def test_parent_send_checkpoint_distinguishes_pre_poll_write_post(self):
        peer=m.FreshPeer(8,7,9,"child",(3,4,5,6,7))
        for case,want in (("pre","started_send_pre_peer"),("poll","started_send_poll"),("write","started_send_write"),("post","started_send_post_peer")):
            with self.subTest(case=case),patch.object(m,"gate"),patch.object(m.common,"_stage_check"),patch.object(m,"_PARENT_STARTED_SEND_CHECKPOINT","started_send"),patch.object(m,"_pipe",side_effect=[ValueError("pre")] if case=="pre" else [(1,2),ValueError("post")] if case=="post" else [(1,2),(1,2)]),patch.object(m.common,"_ready",side_effect=ValueError("poll") if case=="poll" else None),patch.object(m.os,"write",side_effect=ValueError("write") if case=="write" else None,return_value=len(m.WHEN[1])):
                with self.assertRaises(ValueError):m._exchange_frame(peer,8,m.WHEN[1],None,1.0,True)
                self.assertEqual(m._PARENT_STARTED_SEND_CHECKPOINT,want)

    def test_wait_started_clock_distinguishes_measured_stage_global_and_other(self):
        budget=m.common.ObserverBudget(1000000000,1000000000000)
        with patch.object(m,"_CHILD_HOLD_CODE",104),patch.object(m.common,"_clock") as clock:
            clock.return_value=(1000000,1000000000)
            m._diagnostic_wait_started_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,104)
            clock.return_value=(1000000,39999000000)
            m._diagnostic_wait_started_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,110)
            clock.return_value=(1000000,40000000000)
            m._diagnostic_wait_started_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,107)
            clock.return_value=(1000000000,40000000000)
            m._diagnostic_wait_started_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,108)
            self.assertEqual(budget.wall_limit_us,1000000000)

    def test_fresh_passive_wait_is_bounded_by_original_phase1_and_intent(self):
        from dataclasses import replace
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,2)
        with patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
            self.assertEqual(m._fresh_passive_deadline(origin),181.0)
            self.assertEqual(m._fresh_passive_deadline(replace(origin,budget=replace(budget,wall_limit_us=31000000))),31.0)
            self.assertEqual(m._fresh_passive_deadline(replace(origin,budget=replace(budget,mono_limit_ns=21000000000))),21.0)
            for changed in (replace(origin,stage=1),replace(origin,budget=replace(budget,phase1_commitment=None)),replace(origin,budget=replace(budget,wall_limit_us=300000001))):
                with self.assertRaises(ValueError):m._fresh_passive_deadline(changed)
        self.assertIs(origin.budget,budget)

    def test_exact_fresh_frame_has_separate_unchanged_observation_window(self):
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,2)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m.common,"_clock",side_effect=[(1000000,1000000000),(130000000,130000000000),(130000000,130000000000)]),patch.object(m,"_exchange_frame") as exchange:
            self.assertEqual(m._child_when(3),170.0)
            exchange.assert_called_once_with(None,6,m.WHEN[3],budget,181.0,False)
            self.assertEqual(m._CHILD_ORIGIN.stage,3)
            self.assertIs(m._CHILD_ORIGIN.budget,budget)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m.common,"_clock",side_effect=[(1000000,1000000000),(181000000,181000000000)]),patch.object(m,"_exchange_frame") as exchange:
            with self.assertRaises(ValueError):m._child_when(3)
            self.assertIs(m._CHILD_ORIGIN,origin)

    def test_fresh_native_failure_only_fixed_nonsecret_stage(self):
        from tests.deploy import current115_product_test_phase2_fresh_issuer_native_adapter as native
        with patch("builtins.print") as out,patch.object(native.time,"monotonic_ns",return_value=62000000000):
            native._diagnostic_native_failure("native_db_ready",2000000000)
            native._diagnostic_native_failure("not a fixed stage",2000000000)
            out.assert_called_once_with("FRESH_ISSUER_PARENT_HOLD native_db_ready elapsed_seconds=60",flush=True)
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        for wall,mono,code in ((1000000,40000000000,25),(300000000,40000000000,26),(1000000,39999000000,27)):
            with patch.object(m,"_CHILD_HOLD_CODE",22),patch.object(m.common,"_clock",return_value=(wall,mono)):
                m._diagnostic_wait_fresh_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,code)

    def test_retired_passive_wait_retains_original_paired_started_budget(self):
        from dataclasses import replace
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,1,2000000,2000000000)
        with patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
            self.assertEqual(m._retired_passive_deadline(origin),101.0)
            self.assertEqual(m._retired_passive_deadline(replace(origin,budget=replace(budget,wall_limit_us=31000000))),31.0)
            self.assertEqual(m._retired_passive_deadline(replace(origin,budget=replace(budget,mono_limit_ns=21000000000))),21.0)
            for changed in (replace(origin,stage=0),replace(origin,budget=replace(budget,phase1_deadline_us=None)),replace(origin,budget=replace(budget,phase1_commitment="x")),replace(origin,budget=replace(budget,wall_limit_us=300000001)),replace(origin,budget=replace(budget,mono_limit_ns=1000000000))):
                with self.assertRaises(ValueError):m._retired_passive_deadline(changed)
        self.assertIs(origin.budget,budget)

    def test_exact_retired_frame_starts_only_bounded_observation_after_passive(self):
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        origin=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),budget,1.0,1,200000000,200000000000)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m.common,"_clock",side_effect=[(1000000,1000000000),(60000000,60000000000),(60000000,60000000000)]),patch.object(m,"_exchange_frame") as exchange:
            self.assertEqual(m._child_when(2),100.0)
            exchange.assert_called_once_with(None,6,m.WHEN[2],budget,101.0,False)
            self.assertEqual(m._CHILD_ORIGIN.stage,2)
            self.assertIs(m._CHILD_ORIGIN.budget,budget)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m.common,"_clock",side_effect=[(1000000,1000000000),(101000000,101000000000)]),patch.object(m,"_exchange_frame") as exchange:
            with self.assertRaises(ValueError):m._child_when(2)
            exchange.assert_called_once_with(None,6,m.WHEN[2],budget,101.0,False)
            self.assertIs(m._CHILD_ORIGIN,origin)

    def test_retired_wait_diagnostics_and_ack_elapsed_do_not_change_state(self):
        budget=m.common.ObserverBudget(300000000,300000000000,300000000,"a"*64)
        with patch.object(m,"_CHILD_HOLD_CODE",62),patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
            m._diagnostic_wait_retired_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,62)
        for wall,mono,code in ((1000000,40000000000,65),(300000000,40000000000,66),(1000000,39999000000,67)):
            with patch.object(m,"_CHILD_HOLD_CODE",62),patch.object(m.common,"_clock",return_value=(wall,mono)):
                m._diagnostic_wait_retired_clock(budget,40.0);self.assertEqual(m._CHILD_HOLD_CODE,code)
        with patch("builtins.print") as out,patch.object(m.common,"_clock",return_value=(1000000,1000000000)),patch.object(m.time,"monotonic_ns",return_value=62000000000):
            m._diagnostic_parent_failure("retired_send_pre_peer",budget,1000000000,2000000000)
            out.assert_called_once_with("FRESH_EVIDENCE_PARENT_HOLD retired_send_pre_peer remaining_seconds=299 ack1_elapsed_seconds=60",flush=True)

    def test_fresh_ack_classification_only_observes_existing_limits(self):
        budget=m.common.ObserverBudget(300000000,300000000000)
        for wall,mono,want in ((1000000,1000000000,"fresh_ack"),(1000000,40000000000,"fresh_ack_stage_elapsed"),(300000000,40000000000,"fresh_ack_budget_elapsed"),(1000000,39999000000,"fresh_ack_near_stage_boundary")):
            with patch.object(m.common,"_clock",return_value=(wall,mono)):
                self.assertEqual(m._classify_fresh_ack_failure(budget,40.0),want)
                self.assertIn(want,m._PARENT_HOLD_LABELS)
        self.assertEqual((budget.wall_limit_us,budget.mono_limit_ns),(300000000,300000000000))

    def test_started_ack_classification_only_observes_existing_limits(self):
        budget=m.common.ObserverBudget(1000000000,1000000000000)
        for wall,mono,want in ((1000000,1000000000,"started_ack"),(1000000,39999000000,"started_ack_near_stage_boundary"),(1000000,40000000000,"started_ack_stage_elapsed"),(1000000000,40000000000,"started_ack_budget_elapsed")):
            with self.subTest(want=want),patch.object(m.common,"_clock",return_value=(wall,mono)):
                self.assertEqual(m._classify_started_ack_failure(budget,40.0),want)
                self.assertIn(want,m._PARENT_HOLD_LABELS)
        self.assertEqual((budget.wall_limit_us,budget.mono_limit_ns),(1000000000,1000000000000))

    def test_old_live_nested_checkpoint_explicitly_restores_public_stage(self):
        import inspect
        from tests.deploy import current115_product_test_phase2_old_native_live_observer as old
        from tests.deploy import current115_product_test_phase2_child_runtime_locator as loc
        self.assertEqual(tuple(m._child_hold_label(i) for i in (40,57,58,59)),("old_live_after_initial_locator","old_live_after_locator_repeat","old_live_terminal","old_native_readback_complete"))
        source=inspect.getsource(old.observe_old_native_live)
        self.assertLess(source.index("release._old_native(work"),source.index("_set_child_hold_checkpoint(40)"))
        self.assertLess(source.index("release._old_native(after"),source.index("_set_child_hold_checkpoint(57)"))
        self.assertLess(source.index("_set_child_hold_checkpoint(57)"),source.index("_set_child_hold_checkpoint(58)"))
        self.assertLess(inspect.getsource(loc._old_native).index("_set_child_hold_checkpoint(120)"),inspect.getsource(loc._old_native).index("_set_child_hold_checkpoint(59)"))

    def test_parent_ack0_elapsed_is_observation_only(self):
        with patch("builtins.print") as out,patch.object(m.common,"_clock",return_value=(1000000,1000000000)),patch.object(m.time,"monotonic_ns",return_value=42000000000):
            m._diagnostic_parent_failure("started_send",m.common.ObserverBudget(1000000000,1000000000000),1000000000)
            out.assert_called_once_with("FRESH_EVIDENCE_PARENT_HOLD started_send remaining_seconds=900 ack0_elapsed_seconds=41",flush=True)

    def test_failure_diagnostic_only_fixed_code_and_bounded_seconds(self):
        with patch("builtins.print") as out:
            m._diagnostic_child_failure(88)
            out.assert_called_once_with("FRESH_EVIDENCE_CHILD_HOLD started_old_native",flush=True)
            out.reset_mock()
            for code in (-15,78,1000,True,"raw exception"):
                m._diagnostic_child_failure(code)
            self.assertEqual(out.call_count,5)
            self.assertTrue(all(c.args==("FRESH_EVIDENCE_CHILD_HOLD unclassified",) for c in out.call_args_list))
            out.reset_mock();m._diagnostic_child_failure(0);out.assert_not_called()
            with patch.object(m.common,"_clock",return_value=(1000000,1000000000)):
                m._diagnostic_parent_failure("started_ack",m.common.ObserverBudget(2000000000,2000000000000))
                m._diagnostic_parent_failure("started_send",m.common.ObserverBudget(1,1))
                m._diagnostic_parent_failure("raw exception",None)
            self.assertEqual([c.args[0] for c in out.call_args_list],["FRESH_EVIDENCE_PARENT_HOLD started_ack remaining_seconds=900","FRESH_EVIDENCE_PARENT_HOLD started_send remaining_seconds=0"])

    def test_old_native_substage_is_only_fixed_diagnostic_label(self):
        import inspect
        from tests.deploy import current115_product_test_phase2_child_runtime_locator as locator
        source=inspect.getsource(locator._old_native)
        expected=("old_native_public_root","old_native_policy","old_native_inventory","old_native_issuer","old_native_db","old_native_customer","old_native_reviewer","old_native_reviewer_state","old_native_network","old_native_final_readback")
        self.assertEqual(tuple(m._child_hold_label(code) for code in range(111,121)),expected)
        for code in range(111,120):
            self.assertLess(source.index("_set_child_hold_checkpoint("+str(code)+")"),source.index("_set_child_hold_checkpoint("+str(code+1)+")"))
        self.assertEqual(tuple(m._child_hold_label(code) for code in range(124,128)),("old_native_inventory_image","old_native_inventory_container","old_native_inventory_network","old_native_inventory_volume"))
        self.assertEqual(m._child_hold_label(74),"unclassified")

    def test_child_main_maps_only_fixed_nonzero_code_no_exception_text(self):
        with patch.object(m.common,"exact_fd_args",return_value=(3,4,5,6,7)),patch.object(m,"run_fresh_evidence_child",side_effect=ValueError("DO NOT LOG RAW FAILURE")) as run,patch("builtins.print") as out:
            for saved,want in ((88,88),(78,78),(999,78),(True,78)):
                with patch.object(m,"_CHILD_HOLD_CODE",saved):
                    with self.assertRaises(SystemExit) as terminal:m._canonical_child_main()
                    self.assertEqual(terminal.exception.code,want)
            out.assert_not_called();self.assertEqual(run.call_count,4)

    def test_child_boot_cloexec_real_local_descriptors_only(self):
        import os,fcntl
        a,b=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);c,d=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);extras=[os.dup(a) for _ in range(3)]
        fds=tuple(extras)+(a,d)
        try:
            for fd in fds:fcntl.fcntl(fd,fcntl.F_SETFD,0)
            with patch.object(m,"_current"),patch.object(m,"_read_frame"),patch.object(m,"_pipe",side_effect=[m.common._pipe_metadata(a,os.O_RDONLY),m.common._pipe_metadata(d,os.O_WRONLY)]),patch.object(m.common,"_stage_check"):
                m._child_boot(Mock(),fds,None,1.0)
            self.assertTrue(all((fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0 for fd in fds))
        finally:
            for fd in (a,b,c,d,*extras):os.close(fd)

    def test_work_dup_real_cloexec_reaches_protected_intent_mock(self):
        import os,tempfile
        entry=Mock(state="NOT_ATTEMPTED",inode=(1,2))
        with tempfile.TemporaryDirectory() as td:
            work_fd=os.open(td,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with patch.object(m,"gate"),patch.object(m.common,"_scope_fd",return_value=(m.Path(td),(1,2))),patch.object(m,"_entry",return_value=entry),patch.object(m,"_track"),patch.object(m,"_failed_launch"),patch.object(m,"read_fresh_evidence_intent_fds",side_effect=ValueError("mock after dup")) as intent,patch.object(m.subprocess,"Popen") as spawn:
                    with self.assertRaisesRegex(ValueError,"mock after dup"):m.start_fresh_evidence_child(work_fd=work_fd,intent_fd=901,intent_pin_fd=902)
                    intent.assert_called_once_with(901,902);spawn.assert_not_called()
            finally:
                if isinstance(entry.work_fd,int):os.close(entry.work_fd)
                os.close(work_fd)

    def test_child_origin_hard_gate_and_missing_state_before_reads(self):
        with patch.object(m,"gate"),patch.object(m,"_CHILD_ORIGIN_STATE","UNUSED"),patch.object(m,"_self_profile") as profile,patch.object(m,"_local_child") as local:
            with self.assertRaises(ValueError):m.require_fresh_evidence_child_origin(stages=(0,),work_path=m.Path("/mock"))
            profile.assert_not_called();local.assert_not_called()
        with patch.object(m,"gate"),patch.object(m,"_reobserve_child_origin",return_value=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),None,1.0,1)):
            m.require_fresh_evidence_child_origin(stages=(1,),work_fd=5,work_path=m.Path("/mock"))
            for scope in (dict(stages=(0,)),dict(stages=(1,),work_fd=6),dict(stages=(1,),work_path=m.Path("/other")),dict(stages=(True,))):
                with self.assertRaises(ValueError):m.require_fresh_evidence_child_origin(**scope)

    def test_origin_stage_advances_only_after_exact_when_read(self):
        original=m._ChildOrigin(None,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),(),None,1.0,0)
        with patch.object(m,"_CHILD_ORIGIN",original),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",side_effect=lambda **kwargs:m._CHILD_ORIGIN),patch.object(m,"_first_old_window_deadline",return_value=2.0),patch.object(m,"_old_transfer_budget",return_value=None),patch.object(m,"_exchange_frame",side_effect=ValueError("bad frame")) as exchange:
            with self.assertRaises(ValueError):m._child_when(1)
            self.assertIs(m._CHILD_ORIGIN,original)
            with self.assertRaises(ValueError):m._child_when(2)
            self.assertEqual(exchange.call_count,1)
            exchange.side_effect=None
            self.assertEqual(m._child_when(1),2.0)
            exchange.assert_called_with(None,6,m.WHEN[1],None,2.0,False)
            self.assertEqual(m._CHILD_ORIGIN.stage,1)

    def test_origin_reobserves_actual_process_scope_and_pipes(self):
        peer=Mock()
        origin=m._ChildOrigin(peer,(3,4,5,6,7),8,9,m.Path("/mock"),(1,2),((3,4),(5,6)),None,1.0,0)
        with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_self_profile",return_value=("child",origin.fds,8,9)) as profile,patch.object(m,"_local_child",return_value=(origin.work,origin.inode)) as local,patch.object(m,"_pipe",side_effect=[(3,4),(5,6)]) as pipes,patch.object(m.common,"_stage_check") as clock:
            self.assertIs(m._reobserve_child_origin(),origin)
            local.assert_called_once_with(peer,origin.fds);self.assertEqual(pipes.call_count,2);clock.assert_called_once_with(None,1.0)
            profile.return_value=("child",origin.fds,8,10)
            with self.assertRaises(ValueError):m._reobserve_child_origin()
            self.assertEqual(local.call_count,1)
            profile.return_value=("child",origin.fds,8,9);local.return_value=(origin.work,(1,3))
            with self.assertRaises(ValueError):m._reobserve_child_origin()
            self.assertEqual(pipes.call_count,2)

    def test_child_minimal_env_retired_gate_literal(self):
        import ast,inspect
        tree=ast.parse(inspect.getsource(m.start_fresh_evidence_child))
        assignments=[node.value for node in ast.walk(tree) if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id=="env"]
        self.assertEqual(len(assignments),1)
        env=assignments[0];self.assertIsInstance(env,ast.Dict)
        self.assertNotIn(None,env.keys)
        kv={k.value:v for k,v in zip(env.keys,env.values) if isinstance(k,ast.Constant)}
        self.assertEqual(kv["SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY"].value,"yes")
        self.assertNotIn("os.environ",inspect.getsource(m.start_fresh_evidence_child))

    def test_intent_distinct_no_authority(self):
        raw=self._intent();actual=m.validate_fresh_evidence_intent(raw,m.digest(raw),"a"*64,100)
        self.assertEqual(actual.expires_at,900);self.assertFalse(actual.execution_authorized)
        for change in (dict(signing_authorized=True),dict(issuance_authorized=0),dict(execution_authorized=True),dict(read_only_evidence_only=False),dict(action="OPEN_ONE_NATIVE_REVIEWER_IDENTITY_ONLY"),dict(expires_at=1001),dict(expires_at=100),dict(roles=[])):
            bad=self._intent(**change)
            with self.assertRaises(ValueError):m.validate_fresh_evidence_intent(bad,m.digest(bad),"a"*64,100)
        with self.assertRaises(ValueError):m.validate_fresh_evidence_intent(raw,m.digest(raw),"b"*64,100)
    def test_full_profile_frames_refused(self):
        self.assertTrue(m.FRAMES.isdisjoint(m.common.ALL_FRAMES))
        stage=1
        for i in range(1,len(m.WHEN)):
            stage=m.exact_exchange(stage,m.WHEN[i],m.ACK[i])
        self.assertEqual(stage,4)
        for stage,request,ack in ((0,m.WHEN[0],m.ACK[0]),(1,m.common.WHEN[1],m.common.ACK[1]),(3,m.common.WHEN[4],m.common.ACK[4]),(4,m.FINAL_RELEASE,m.FINAL_RECEIVED)):
            with self.assertRaises(ValueError):m.exact_exchange(stage,request,ack)
        self.assertNotEqual(m._expected_argv("child",(3,4,5,6,7)),m.common._expected_argv("child",(3,4,5,6,7)))
    def test_gate_before_resources(self):
        with patch.object(m.os,"dup") as dup,patch.object(m,"_read_fd") as read,patch.object(m.subprocess,"Popen") as spawn:
            with self.assertRaises(ValueError):m.start_fresh_evidence_child(work_fd=5,intent_fd=3,intent_pin_fd=4)
            with self.assertRaises(ValueError):m.run_fresh_evidence_child((3,4,5,6,7))
            with self.assertRaises(ValueError):m.read_fresh_evidence_intent_fds(3,4)
            dup.assert_not_called();read.assert_not_called();spawn.assert_not_called()
    def test_budget_not_prelim_intent(self):
        from tests.deploy.current115_product_test_post_start_a01_identity_custody import IntentMetadata
        with patch.object(m.common,"_clock",return_value=(100000000,1000000000)):
            b=m._budget(m.FreshEvidenceIntent("a"*64,"b"*64,900));self.assertEqual(b.wall_limit_us,900000000)
            with self.assertRaises(ValueError):m._budget(IntentMetadata("a"*64,"b"*64,900))
    def test_stage_and_terminal_mock_order(self):
        process=Mock();order=[];process.wait.side_effect=lambda **kw:order.append("wait") or 0
        c=m.FreshEvidenceController(process,None,8,9,10,None,1)
        entry=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="RUNNING",controller=c,work_fd=10)
        def finish(e):
            order.append(10);c.work_fd=-1;e.state="REAPED"
        with patch.object(m,"_controller_entry",return_value=entry),patch.object(m.common,"_stage_deadline",return_value=2),patch.object(m,"_exchange_frame",side_effect=lambda *a:order.append(a[2])),patch.object(m.common,"_stage_check"),patch.object(m.common,"_remaining",return_value=1),patch.object(m,"_close_tracked",side_effect=lambda e,fd:order.append(fd)),patch.object(m,"_exact_reaped"),patch.object(m,"_finish_registry",side_effect=finish):
            for stage in (1,2,3):m._parent_stage(c,stage)
            m._finish(c)
        self.assertEqual(order,[m.WHEN[1],m.ACK[1],m.WHEN[2],m.ACK[2],m.WHEN[3],m.ACK[3],m.FINAL_RELEASE,m.FINAL_RECEIVED,9,"wait",8,10])
        self.assertEqual((c.read_fd,c.write_fd,c.work_fd,c.stage),(-1,-1,-1,5))
        with patch.object(m,"_exchange_frame") as io:
            with self.assertRaises(ValueError):m._parent_stage(c,4)
            io.assert_not_called()
    def test_failed_receipt_never_closes(self):
        c=m.FreshEvidenceController(Mock(),None,8,9,10,None,4)
        with patch.object(m,"_controller_entry",return_value=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="RUNNING")),patch.object(m.common,"_stage_deadline",return_value=2),patch.object(m,"_exchange_frame",side_effect=[None,ValueError("mock bad receipt")]),patch.object(m,"_close_tracked") as close:
            with self.assertRaises(ValueError):m._finish(c)
            close.assert_not_called();c.process.wait.assert_not_called()

    def test_registry_absence_requires_exact_registered_state(self):
        work=m.Path("/mock-work")
        entry=m._OwnedLaunch(work,(1,2),3,4)
        with patch.object(m,"gate"),patch.object(m,"_entry",return_value=entry):
            self.assertIs(m.verify_fresh_evidence_child_absent(work),True)
            for state in ("STARTING","LAUNCH_UNKNOWN","RUNNING","HOLD"):
                entry.state=state
                with self.assertRaises(ValueError):m.verify_fresh_evidence_child_absent(work)
            entry.state="NOT_ATTEMPTED";entry.fd_uncertain=True
            with self.assertRaises(ValueError):m.verify_fresh_evidence_child_absent(work)
        with patch.dict(m._OWNED_WORK,{},clear=True),patch.object(m,"gate"):
            with self.assertRaises(ValueError):m.verify_fresh_evidence_child_absent(work)
        with patch.dict(m._OWNED_WORK,{work:entry},clear=True),patch.object(m,"_work_identity",return_value=(9,9)),patch.object(m,"_parent_identity",return_value=(3,4)):
            with self.assertRaises(ValueError):m._entry(work)

    def test_unknown_launch_preserves_work(self):
        e=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="LAUNCH_UNKNOWN",launched=True,work_fd=8,owned={8:(1,),9:(2,)})
        def close(e,fds):
            self.assertEqual(fds,(9,));del e.owned[9]
        with patch.object(m,"_close_tracked_many",side_effect=close),patch.object(m,"_close_tracked") as work_close:
            with self.assertRaises(ValueError):m._failed_launch(e)
            work_close.assert_not_called()
        self.assertEqual((e.state,e.work_fd,e.owned),("HOLD",8,{8:(1,)}))

    def test_reap_mismatch_preserves_work(self):
        p=Mock();e=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="LAUNCH_UNKNOWN",launched=True,process=p,pid=55,startticks=99,work_fd=8,owned={8:(1,)})
        with patch.object(m,"_close_tracked_many"),patch.object(m,"_exact_reaped",side_effect=ValueError("mock PID/reap mismatch")),patch.object(m,"_close_tracked") as close:
            with self.assertRaises(ValueError):m._failed_launch(e)
            p.wait.assert_called_once_with(timeout=5);close.assert_not_called()
        self.assertEqual((e.state,e.work_fd),("HOLD",8))

    def test_exact_FD_mismatch_no_close(self):
        e=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,work_fd=8,owned={8:(1,)})
        with patch.object(m,"_fd_ident",return_value=(2,)),patch.object(m.os,"close") as close:
            with self.assertRaises(ValueError):m._close_tracked(e,8)
            close.assert_not_called()
        self.assertEqual(e.owned,{8:(1,)})

    def test_reaped_partial_without_controller(self):
        p=Mock();e=m._OwnedLaunch(m.Path("/mock"),(1,2),3,4,state="LAUNCH_UNKNOWN",launched=True,process=p,pid=55,startticks=99,work_fd=8,owned={8:(1,)})
        def close(e,fd):del e.owned[fd];e.work_fd=None
        with patch.object(m,"_close_tracked_many"),patch.object(m,"_exact_reaped"),patch.object(m,"_close_tracked",side_effect=close):
            m._failed_launch(e)
        self.assertEqual((e.state,e.work_fd,e.owned),("REAPED",None,{}))
        with patch.object(m,"gate"),patch.object(m,"_entry",return_value=e),patch.object(m,"_exact_reaped"):
            self.assertIs(m.verify_fresh_evidence_child_absent(e.work),True)

    def test_installer_root_exact_registered_never_work(self):
        root=m.Path("/tmp/smarton-prospective115-aaaaaaaaaaaa-bbbbbbbb")
        with patch.dict(m._OWNED_ROOTS,{},clear=True),patch.dict(m._OWNED_WORK,{},clear=True),patch.object(m,"gate"),patch.object(m,"_installer_identity",return_value=(1,2)),patch.object(m,"_parent_identity",return_value=(3,4)),patch.object(m.Path,"iterdir",return_value=[]):
            with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)
            m.register_fresh_evidence_installer_root(root)
            self.assertIs(m.verify_fresh_evidence_installer_absent(root),True)
            with self.assertRaises(ValueError):m.register_fresh_evidence_installer_root(root)
            with patch.object(m,"_installer_identity",return_value=(9,9)):
                with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)
            with patch.object(m.Path,"iterdir",return_value=[root/"smarton-product-business-aaaaaaaaaaaa"]):
                with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)

    def test_failed_work_registration_holds_outer(self):
        root=m.Path("/tmp/smarton-prospective115-aaaaaaaaaaaa-bbbbbbbb");work=root/"smarton-product-business-aaaaaaaaaaaa"
        owner=m._OwnedInstallerRoot(root,(1,2),3,4)
        with patch.dict(m._OWNED_WORK,{},clear=True),patch.object(m,"gate"),patch.object(m,"_root_entry",return_value=owner),patch.object(m,"_work_identity",side_effect=ValueError("mock work inode")),patch.object(m.Path,"iterdir",return_value=[]):
            with self.assertRaises(ValueError):m.register_fresh_evidence_work(work)
            self.assertEqual(owner.work,work)
            with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)

    def test_installer_requires_checked_removal_and_reap(self):
        root=m.Path("/tmp/smarton-prospective115-aaaaaaaaaaaa-bbbbbbbb");work=root/"smarton-product-business-aaaaaaaaaaaa"
        owner=m._OwnedInstallerRoot(root,(1,2),3,4,work)
        entry=m._OwnedLaunch(work,(5,6),3,4,state="HOLD")
        with patch.dict(m._OWNED_WORK,{work:entry},clear=True),patch.object(m,"gate"),patch.object(m,"_root_entry",return_value=owner),patch.object(m.Path,"iterdir",return_value=[]),patch.object(m.os.path,"lexists",return_value=False):
            with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)
            entry.removal_verified=True
            with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)
            entry.state="REAPED";entry.launched=True
            with patch.object(m,"_exact_reaped",side_effect=ValueError("mock reap mismatch")):
                with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)
            with patch.object(m,"_exact_reaped"):
                self.assertIs(m.verify_fresh_evidence_installer_absent(root),True)
                with patch.object(m.os.path,"lexists",return_value=True):
                    with self.assertRaises(ValueError):m.verify_fresh_evidence_installer_absent(root)

if __name__=="__main__":unittest.main()
