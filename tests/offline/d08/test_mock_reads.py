import asyncio
import json
import unittest
from unittest.mock import patch

from internal.workflows.mock_reads import MockAPI, Reading, WorkflowReads, mock_report


class SyntheticReads(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.api = MockAPI('orchard')
        self.model = WorkflowReads(self.api)
        self.model.reset('orchard')
        for key in ('connection', 'strategy', 'job'):
            await self.model.refresh(key)
        self.initial = self.model.snapshot()

    def assertCleared(self):
        self.assertEqual(self.model.snapshot(), dict.fromkeys(
            ('connection', 'strategy', 'job'), Reading('Unknown', 'Unknown')))

    async def delay_job(self):
        """Capture a successful result now, deliver it after the next transition."""
        captured = asyncio.Event()
        delivery = asyncio.Event()
        get = self.api.get

        async def delayed(scope, resource):
            result = await get(scope, resource)
            captured.set()
            await delivery.wait()
            return result

        with patch.object(self.api, 'get', delayed):
            task = asyncio.create_task(self.model.refresh('job'))
            await asyncio.wait_for(captured.wait(), timeout=1)
        return delivery, task

    async def test_queued_job_read_cannot_supersede_newer_stop(self):
        queued = self.model.refresh('job')
        self.api.states['job'] = 'Stopped'
        await self.model.refresh('job')
        reads = self.api.reads.copy()
        self.api.states['job'] = 'Running'
        await queued
        self.assertEqual(self.model.snapshot()['job'], Reading('Stopped', 'Simulated'))
        self.assertEqual(self.api.reads, reads)

    async def test_job_failure_preserves_draft_and_read_only(self):
        for state in ('Queued', 'Running', 'Failed'):
            self.api.states['job'] = state
            await self.model.refresh('job')
            self.assertEqual(self.model.snapshot(), {
                'connection': Reading('Read-only', 'Simulated'),
                'strategy': Reading('Draft', 'Simulated'),
                'job': Reading(state, 'Simulated'),
            })

    async def test_pilot_reconnect_and_recovery_replace_all_prior_readings(self):
        # Synthetic input combinations only; the pilot adapter is independently owned.
        for job, connection, strategy in (
            ('Completed', 'Read-only', 'Draft'),
            ('Stopped', 'Expired', None),
            ('Stopped', None, None),
            ('Completed', 'Read-only', 'Draft'),
        ):
            with self.subTest(job=job, connection=connection):
                self.api.states = dict(job=job, connection=connection, strategy=strategy)
                self.assertEqual(await self.model.refresh_report(), {
                    'job': {'state': job, 'source': 'Simulated'},
                    'connection': {'state': connection or 'Unknown',
                                   'source': 'Simulated' if connection else 'Unknown'},
                    'strategy': {'state': strategy or 'Unknown',
                                 'source': 'Simulated' if strategy else 'Unknown'},
                })

    async def test_partial_mock_snapshot_preserves_stop_until_strategy_returns(self):
        del self.api.states['strategy']
        self.api.states['job'] = 'Stopped'
        report = await self.model.refresh_report()
        self.assertEqual(report, {
            'connection': {'state': 'Read-only', 'source': 'Simulated'},
            'strategy': {'state': 'Unknown', 'source': 'Unknown'},
            'job': {'state': 'Stopped', 'source': 'Simulated'},
        })
        self.api.states['strategy'] = 'Draft'
        recovered = await self.model.refresh_report()
        self.assertEqual(recovered['strategy'], {'state': 'Draft', 'source': 'Simulated'})
        self.assertEqual(recovered['job'], report['job'])

    async def test_strategy_timeout_missing_state_then_recovery(self):
        reply = await self.api.get('orchard', 'strategy')
        del reply['state']
        with patch.object(self.api, 'get', side_effect=[TimeoutError, reply]):
            for _ in range(2):
                await self.model.refresh('strategy')
                self.assertEqual(self.model.snapshot(), dict(self.initial, strategy=Reading()))
        await self.model.refresh('strategy')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_invalid_strategy_json_isolated_until_fresh_read(self):
        error = json.JSONDecodeError('Incomplete reply', '{', 1)
        with patch.object(self.api, 'get', side_effect=error) as get:
            await self.model.refresh('strategy')
            get.assert_awaited_once_with('orchard', 'strategy')
        self.assertEqual(self.model.snapshot(), dict(self.initial, strategy=Reading()))
        await self.model.refresh('strategy')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_stalled_strategy_expires_without_retry_then_recovers(self):
        async def stalled(scope, resource):
            await asyncio.Event().wait()

        with patch.object(self.api, 'get', side_effect=stalled) as get:
            await asyncio.wait_for(self.model.refresh('strategy', timeout=0), timeout=1)
            get.assert_awaited_once_with('orchard', 'strategy')
        self.assertEqual(self.model.snapshot(), dict(self.initial, strategy=Reading()))
        await self.model.refresh('strategy')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_cancelled_refresh_leaves_only_pending_resource_unknown(self):
        _, task = await self.delay_job()
        expected = dict(self.initial, job=Reading())
        self.assertEqual(self.model.snapshot(), expected)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.model.snapshot(), expected)
        await self.model.refresh('job')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_invalid_timeout_cannot_confirm_access(self):
        reads = self.api.reads.copy()
        for timeout in (float('nan'), float('inf'), None, True, '5'):
            await self.model.refresh('connection', timeout=timeout)
            self.assertEqual(self.model.snapshot(), dict(self.initial, connection=Reading()))
            self.assertEqual(self.api.reads, reads)
        await self.model.refresh('connection', timeout=0.5)
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_immediate_reply_cannot_confirm_access_at_deadline(self):
        await self.model.refresh('connection', timeout=0)
        self.assertEqual(self.model.snapshot(), dict(self.initial, connection=Reading()))
        await self.model.refresh('connection')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_overdue_result_cannot_confirm_connection(self):
        reply = await self.api.get('orchard', 'connection')

        async def late(scope, resource):
            try:
                await asyncio.sleep(0)
            except asyncio.CancelledError:
                return reply
            self.fail('Expected deadline cancellation')

        with patch.object(self.api, 'get', late):
            await self.model.refresh('connection', timeout=0)
        self.assertEqual(self.model.snapshot(), dict(self.initial, connection=Reading()))

    async def test_expired_requires_fresh_confirmation(self):
        self.api.states['connection'] = 'Expired'
        await self.model.refresh('connection')
        self.assertEqual(self.model.snapshot()['connection'], Reading('Expired', 'Simulated'))
        self.api.states['connection'] = 'Read-only'
        with patch.object(self.api, 'get', side_effect=TimeoutError):
            await self.model.refresh('connection')
        self.assertEqual(self.model.snapshot()['connection'], Reading())
        await self.model.refresh('connection')
        self.assertEqual(self.model.snapshot(), self.initial)

    async def test_logout_stops_reads_but_service_can_finish(self):
        self.api.states['job'] = 'Running'
        await self.model.refresh('job')
        self.model.reset()
        self.assertCleared()
        self.assertEqual(self.api.states['job'], 'Running')
        count = len(self.api.reads)
        self.api.states['job'] = 'Completed'
        await self.model.refresh('job')
        self.assertEqual(len(self.api.reads), count)
        self.model.reset('orchard')
        self.assertCleared()
        await self.model.refresh('job')
        self.assertEqual(self.model.snapshot()['job'], Reading('Completed', 'Simulated'))

    async def test_late_denial_invalidates_only_its_original_session(self):
        for reconnect in (True, False):
            with self.subTest(reconnect=reconnect):
                started = asyncio.Event()
                release = asyncio.Event()

                async def denied(scope, resource):
                    started.set()
                    await release.wait()
                    raise PermissionError

                with patch.object(self.api, 'get', denied):
                    task = asyncio.create_task(self.model.refresh('job'))
                    await asyncio.wait_for(started.wait(), timeout=1)
                if reconnect:
                    self.model.reset('orchard')
                await self.model.refresh_report()
                release.set()
                await task
                if reconnect:
                    self.assertEqual(self.model.snapshot(), self.initial)
                else:
                    self.assertCleared()
                    reads = self.api.reads.copy()
                    self.assertIsNone(await self.model.refresh_report())
                    self.assertEqual(self.api.reads, reads)

    async def test_denied_scope_discards_pending_result_and_stops_polling(self):
        delivery, task = await self.delay_job()
        self.model.reset('meadow')
        self.assertCleared()
        self.api.reads.clear()
        await self.model.refresh('connection')
        delivery.set()
        await task
        await self.model.refresh('job')
        self.assertCleared()
        self.assertEqual(self.api.reads, [('meadow', 'connection')])

    async def test_reconnect_does_not_resume_stopped_job(self):
        self.api.states['job'] = 'Running'
        delivery, task = await self.delay_job()
        self.model.reset('orchard')
        self.api.states['job'] = 'Stopped'
        await self.model.refresh('job')
        delivery.set()
        await task
        self.assertEqual(self.model.snapshot()['job'], Reading('Stopped', 'Simulated'))
        self.assertEqual(self.api.states['job'], 'Stopped')

    async def test_queued_read_cannot_inherit_a_new_session(self):
        for scope in ('orchard', 'meadow'):
            queued = self.model.refresh('job')
            self.api.allowed_scope = scope
            self.model.reset(scope)
            self.api.reads.clear()
            await queued
            self.assertEqual(self.api.reads, [])
            self.assertCleared()
            await self.model.refresh('job')
            self.assertEqual(self.api.reads, [(scope, 'job')])
            self.assertEqual(self.model.snapshot()['job'], Reading('Queued', 'Simulated'))

    async def test_invalid_scope_stops_reads_even_if_mock_accepts_it(self):
        for scope in (True, 1, ['orchard'], '  ', ' orchard'):
            self.api.allowed_scope = scope
            self.model.reset(scope)
            self.api.reads.clear()
            await self.model.refresh('job')
            self.assertEqual(self.api.reads, [])
            self.assertCleared()

    async def test_wrong_scope_reply_clears_all_resources(self):
        reply = await self.api.get('orchard', 'job')
        with patch.object(self.api, 'get', return_value=dict(reply, scope='meadow')):
            await self.model.refresh('job')
        self.assertCleared()

    async def test_report_stops_at_access_denial(self):
        self.api.reads.clear()
        self.model.reset('meadow')
        self.assertIsNone(await self.model.refresh_report())
        self.assertEqual(self.api.reads, [('meadow', 'connection')])
        self.assertCleared()

    async def test_report_drops_reconnected_session_during_final_read(self):
        get = self.api.get

        async def reconnect(scope, resource):
            reply = await get(scope, resource)
            if resource == 'job':
                self.model.reset(scope)
                await self.model.refresh('connection')
            return reply

        with patch.object(self.api, 'get', side_effect=reconnect):
            self.assertIsNone(await self.model.refresh_report())
        self.assertEqual(self.model.snapshot(), dict(self.initial, strategy=Reading(), job=Reading()))

    async def test_report_keeps_stop_when_strategy_times_out(self):
        await self.assert_stop_after_strategy_error(TimeoutError())

    async def test_report_keeps_stop_on_truncated_strategy_read(self):
        await self.assert_stop_after_strategy_error(asyncio.IncompleteReadError(b'{', 2))

    async def test_report_keeps_stop_on_invalid_strategy_encoding(self):
        with self.assertRaises(UnicodeDecodeError) as error:
            json.loads(b'"\xff"')
        await self.assert_stop_after_strategy_error(error.exception)

    async def assert_stop_after_strategy_error(self, error):
        get = self.api.get

        async def partial(scope, resource):
            if resource == 'strategy':
                raise error
            return await get(scope, resource)

        self.api.states['job'] = 'Stopped'
        with patch.object(self.api, 'get', side_effect=partial):
            report = await self.model.refresh_report()
        self.assertEqual(report['strategy'], {'state': 'Unknown', 'source': 'Unknown'})
        self.assertEqual(report['job'], {'state': 'Stopped', 'source': 'Simulated'})

    async def test_report_excludes_scope_and_raw_metadata(self):
        expected = {
            'connection': {'state': 'Read-only', 'source': 'Simulated'},
            'strategy': {'state': 'Draft', 'source': 'Simulated'},
            'job': {'state': 'Queued', 'source': 'Simulated'},
        }
        self.assertEqual(await mock_report(), expected)
        reply = await self.api.get('orchard', 'job')
        with patch.object(self.api, 'get', return_value=dict(reply, detail='internal')):
            await self.model.refresh('job')
        self.assertEqual(self.model.report(), expected)

    async def test_connection_loss_invalidates_only_affected_read(self):
        with patch.object(self.api, 'get', side_effect=ConnectionResetError):
            await self.model.refresh('connection')
        self.assertEqual(self.model.snapshot(), dict(self.initial, connection=Reading()))
        self.assertEqual(self.model.report()['connection'],
                         {'state': 'Unknown', 'source': 'Unknown'})

    async def test_late_success_cannot_replace_newer_failure_in_same_session(self):
        delivery, task = await self.delay_job()
        with patch.object(self.api, 'get', side_effect=TimeoutError):
            await self.model.refresh('job')
        delivery.set()
        await task
        self.assertEqual(self.model.snapshot(), dict(self.initial, job=Reading()))

    async def test_untrusted_provenance_and_invalid_states_are_unknown(self):
        reply = await self.api.get('orchard', 'strategy')
        for change in ({'source': 'Actual'}, {'state': 'Approved'},
                       {'state': []}, {'resource': 'job'}):
            with self.subTest(change=change):
                await self.model.refresh('strategy')
                with patch.object(self.api, 'get', return_value={**reply, **change}):
                    await self.model.refresh('strategy')
                self.assertEqual(self.model.snapshot()['strategy'], Reading())
