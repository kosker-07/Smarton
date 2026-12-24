"""Synthetic tests for strategy admission (DeepSeek route reservation/settlement).

One test per PILOT-DELIVERY 24 Dec 05:08 defect (D1-D7), plus supporting cases.
Authored only — not run locally (local test execution is forbidden).
"""

import unittest
from datetime import date

from internal.budget.strategy_admission import (
    AdmissionError,
    HoldState,
    MAX_CONTEXT_TOKENS,
    Reservation,
    Settlement,
    admit_reservation,
    hold_state,
    inputs_for_d10,
    micro_usd_to_cents,
    peak_price_micro_usd,
    settle_from_usage,
)

PERIOD = date(2026, 12, 1)
RIGHTS = dict(has_tenant_right=True, has_owner_right=True)


def admit(**overrides):
    kwargs = dict(
        tenant_id='tenant1',
        request_id='req-1',
        model='deepseek-flash',
        input_tokens_estimate=500_000,
        output_tokens_estimate=0,
        period_start=PERIOD,
        currency='USD',
        known_request_ids=set(),
    )
    kwargs.update(RIGHTS)
    kwargs.update(overrides)
    return admit_reservation(**kwargs)


class DefectTests(unittest.TestCase):
    """D1: duplicate request ID refused.
    D2: refusals raised as AdmissionError, never returned.
    D3: model and currency allowlisted (deepseek-flash, USD).
    D4: integer micro-USD, rounded up, one token never zero.
    D5: cap enforcement lives in postgres.py locked row (not caller-supplied).
    D6: actual cost above hold reported in excess_micro_usd.
    D7: bool and non-int token counts refused.
    D8: output_tokens_estimate must not exceed MAX_OUTPUT_TOKENS=4096.
    """

    def test_d1_duplicate_request_id_refused(self):
        admit(request_id='req-dup', known_request_ids=set())
        with self.assertRaises(AdmissionError) as ctx:
            admit(request_id='req-dup', known_request_ids={'req-dup'})
        self.assertEqual(ctx.exception.args[0], 'duplicate_request_id')

    def test_d2_refusals_are_raised_not_returned(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=False, has_owner_right=True)
        self.assertEqual(ctx.exception.args[0], 'no_right')
        with self.assertRaises(AdmissionError) as ctx:
            settle_from_usage(
                'req-1', 'tenant1', True, 500, 150, PERIOD, 'USD', usage_present=True,
            )
        self.assertEqual(ctx.exception.args[0], 'invalid_tokens')

    def test_d3_model_and_currency_allowlisted(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(model='gpt-4')
        self.assertEqual(ctx.exception.args[0], 'model_not_allowed')
        with self.assertRaises(AdmissionError) as ctx:
            admit(currency='EUR')
        self.assertEqual(ctx.exception.args[0], 'currency_not_allowed')
        ok = admit()
        self.assertIsInstance(ok, Reservation)
        with self.assertRaises(AdmissionError) as ctx:
            settle_from_usage('req-1', 'tenant1', 1000, 500, 150, PERIOD, 'EUR', usage_present=True)
        self.assertEqual(ctx.exception.args[0], 'currency_not_allowed')

    def test_d4_integer_micro_usd_rounded_up_never_zero(self):
        self.assertEqual(peak_price_micro_usd(1_000_000, 0), 300_000)  # 0.30 USD
        self.assertEqual(peak_price_micro_usd(0, 1_000_000), 1_200_000)  # 1.20 USD
        self.assertEqual(peak_price_micro_usd(1_000_000, 1_000_000), 1_500_000)
        # one input token: 3 tenths of a micro-USD -> ceiling 1 micro-USD, not 0
        self.assertEqual(peak_price_micro_usd(1, 0), 1)
        self.assertEqual(peak_price_micro_usd(0, 1), 2)  # 12 tenths -> 2
        self.assertEqual(peak_price_micro_usd(0, 0), 0)

    def test_d6_actual_cost_above_hold_reported(self):
        result = settle_from_usage(
            'req-1', 'tenant1', 1_000_000, 1_000_000, 100, PERIOD, 'USD', usage_present=True,
        )
        self.assertIsInstance(result, Settlement)
        self.assertEqual(result.actual_micro_usd, 1_500_000)
        self.assertEqual(result.held_micro_usd, 100)
        self.assertEqual(result.released_micro_usd, 0)
        self.assertEqual(result.excess_micro_usd, 1_499_900)
        self.assertFalse(result.missing_usage)

    def test_d7_bool_and_non_int_token_counts_refused(self):
        for bad in (True, False, 1.5, '1000', None, [1000]):
            with self.assertRaises(AdmissionError) as ctx:
                admit(input_tokens_estimate=bad)
            self.assertEqual(ctx.exception.args[0], 'invalid_tokens')
            with self.assertRaises(AdmissionError) as ctx:
                admit(output_tokens_estimate=bad)
            self.assertEqual(ctx.exception.args[0], 'invalid_tokens')
        for bad in (True, 1.5, '500', None):
            with self.assertRaises(AdmissionError) as ctx:
                settle_from_usage('req-1', 'tenant1', bad, 500, 150, PERIOD, 'USD', usage_present=True)
            self.assertEqual(ctx.exception.args[0], 'invalid_tokens')


class PeakPriceTests(unittest.TestCase):
    def test_peak_price_deepseek_values(self):
        self.assertEqual(peak_price_micro_usd(1_000_000, 0), 300_000)
        self.assertEqual(peak_price_micro_usd(0, 1_000_000), 1_200_000)
        self.assertEqual(peak_price_micro_usd(1_000_000, 1_000_000), 1_500_000)

    def test_peak_price_rounds_up(self):
        self.assertEqual(peak_price_micro_usd(1000, 500), 900)  # 9000 tenths -> 900


class AdmitReservationTests(unittest.TestCase):
    def test_admit_reservation_approved_within_cap(self):
        result = admit(input_tokens_estimate=1_000_000, output_tokens_estimate=0)
        self.assertIsInstance(result, Reservation)
        self.assertEqual(result.reserved_cents, 30)
        self.assertEqual(result.upper_bound_micro_usd, 300_000)
        self.assertEqual(result.request_id, 'req-1')
        self.assertEqual(result.currency, 'USD')

    def test_reserved_cents_and_upper_bound_typed_fields(self):
        # 900 micro-USD -> 1 cent hold, transport stays 900 micro-USD
        result = admit(input_tokens_estimate=1000, output_tokens_estimate=500)
        self.assertEqual(result.reserved_cents, 1)
        self.assertEqual(result.upper_bound_micro_usd, 900)
        # 300,000 micro-USD -> 30 cents hold, transport stays 300,000 micro-USD
        result = admit(input_tokens_estimate=1_000_000, output_tokens_estimate=0)
        self.assertEqual(result.reserved_cents, 30)
        self.assertEqual(result.upper_bound_micro_usd, 300_000)
        # no field holds a value of the other unit
        self.assertNotEqual(result.reserved_cents, result.upper_bound_micro_usd)

    def test_zero_tokens_refused_before_any_reservation(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(input_tokens_estimate=0, output_tokens_estimate=0)
        self.assertEqual(ctx.exception.args[0], 'price_unknown_not_free')

    def test_admit_reservation_no_rights_raised(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=False, has_owner_right=True)
        self.assertEqual(ctx.exception.args[0], 'no_right')
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=True, has_owner_right=False)
        self.assertEqual(ctx.exception.args[0], 'no_right')

    def test_admit_reservation_invalid_tokens(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(input_tokens_estimate=-1)
        self.assertEqual(ctx.exception.args[0], 'invalid_tokens')

    def test_admit_reservation_zero_tokens_refused(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(input_tokens_estimate=0, output_tokens_estimate=0)
        self.assertEqual(ctx.exception.args[0], 'price_unknown_not_free')


class OutputTokenLimitTests(unittest.TestCase):
    """PILOT-DELIVERY: output_tokens_estimate must not exceed 4096.

    output_tokens_estimate=4096 -> admitted (<= MAX_OUTPUT_TOKENS).
    output_tokens_estimate=4097 -> refused ('output_tokens_exceeded').
    """

    def test_output_tokens_at_limit_admitted(self):
        result = admit(output_tokens_estimate=4096, input_tokens_estimate=0)
        self.assertIsInstance(result, Reservation)
        self.assertEqual(result.output_tokens_estimate, 4096)

    def test_output_tokens_one_over_limit_refused(self):
        with self.assertRaises(AdmissionError) as ctx:
            admit(output_tokens_estimate=4097, input_tokens_estimate=0)
        self.assertEqual(ctx.exception.args[0], 'output_tokens_exceeded')


class SettleFromUsageTests(unittest.TestCase):
    def test_settle_with_usage_present(self):
        result = settle_from_usage(
            'req-1', 'tenant1', 1_000_000, 500_000, 900_000, PERIOD, 'USD', usage_present=True,
        )
        self.assertEqual(result.actual_micro_usd, 300_000 + 600_000)
        self.assertEqual(result.released_micro_usd, 0)
        self.assertEqual(result.excess_micro_usd, 0)
        self.assertFalse(result.missing_usage)

    def test_settle_missing_usage_keeps_hold(self):
        result = settle_from_usage(
            'req-1', 'tenant1', 0, 0, 150, PERIOD, 'USD', usage_present=False,
        )
        self.assertEqual(result.actual_micro_usd, 0)
        self.assertEqual(result.held_micro_usd, 150)
        self.assertEqual(result.released_micro_usd, 0)
        self.assertEqual(result.excess_micro_usd, 0)
        self.assertTrue(result.missing_usage)

    def test_settle_unknown_result_keeps_hold(self):
        result = settle_from_usage(
            'req-1', 'tenant1', 1_000_000, 1_000_000, 300, PERIOD, 'USD', usage_present=False,
        )
        self.assertEqual(result.held_micro_usd, 300)
        self.assertEqual(result.released_micro_usd, 0)
        self.assertEqual(result.excess_micro_usd, 0)
        self.assertTrue(result.missing_usage)


class HoldStateTests(unittest.TestCase):
    def test_hold_state_missing_usage(self):
        state = hold_state('req-1', 150, False)
        self.assertTrue(state.missing_usage)
        self.assertFalse(state.settled)

    def test_hold_state_settled(self):
        state = hold_state('req-1', 0, True)
        self.assertFalse(state.missing_usage)
        self.assertTrue(state.settled)


class InputsForD10Tests(unittest.TestCase):
    def test_inputs_for_d10_returns_required_fields(self):
        inputs = inputs_for_d10()
        for key in (
            'tenant_id', 'request_id', 'model', 'input_tokens_estimate',
            'output_tokens_estimate', 'period_start', 'currency',
            'known_request_ids', 'has_tenant_right', 'has_owner_right', 'usage_present',
        ):
            self.assertIn(key, inputs)


class MicroUsdToCentsTests(unittest.TestCase):
    """PILOT-DELIVERY 24 Dec 10:50 / 12:15: micro-USD rounded up to a cent once at
    admission; bad values (non-int, bool, 0, negative) raise ValueError, never 0.
    """

    def test_micro_usd_to_cents_basic_rounding(self):
        self.assertEqual(micro_usd_to_cents(1), 1)
        self.assertEqual(micro_usd_to_cents(900), 1)
        self.assertEqual(micro_usd_to_cents(9_999), 1)
        self.assertEqual(micro_usd_to_cents(10_000), 1)
        self.assertEqual(micro_usd_to_cents(10_001), 2)

    def test_micro_usd_to_cents_refused_values_raise(self):
        for bad in (0, -1, -100, True, False, 1.5, '1000', None, [1000]):
            with self.assertRaises(ValueError):
                micro_usd_to_cents(bad)


class TypeFailClosedTests(unittest.TestCase):
    """PILOT-DELIVERY 07:45: fail closed on types."""

    def test_rights_must_be_exactly_true_not_truthy(self):
        # truthy non-True values must be refused
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=1, has_owner_right=True)
        self.assertEqual(ctx.exception.args[0], 'no_right')
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=True, has_owner_right='yes')
        self.assertEqual(ctx.exception.args[0], 'no_right')
        with self.assertRaises(AdmissionError) as ctx:
            admit(has_tenant_right=True, has_owner_right=0)
        self.assertEqual(ctx.exception.args[0], 'no_right')
        # exactly True is admitted
        ok = admit(has_tenant_right=True, has_owner_right=True)
        self.assertIsInstance(ok, Reservation)

    def test_input_plus_output_must_fit_context(self):
        # output at the 4096 ceiling passes the output check first
        ok = admit(
            request_id='req-context-ok',
            input_tokens_estimate=100,
            output_tokens_estimate=4096,
        )
        self.assertIsInstance(ok, Reservation)
        self.assertEqual(ok.output_tokens_estimate, 4096)
        # input over 1,000,000 with output 4096: output check passes,
        # context check (input + output > MAX_CONTEXT_TOKENS) refuses.
        # Order of checks unchanged: context before output limit.
        with self.assertRaises(AdmissionError) as ctx:
            admit(
                request_id='req-context-over',
                input_tokens_estimate=1_000_001,
                output_tokens_estimate=4096,
            )
        self.assertEqual(ctx.exception.args[0], 'context_exceeded')


if __name__ == '__main__':
    unittest.main()
