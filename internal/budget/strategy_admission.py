"""Strategy admission: pure rules for DeepSeek route reservation and settlement.

One reservation per request ID, at peak price, inside the USD 100 total cap.
Settle from usage (prompt_tokens/completion_tokens). Missing usage or unknown
result keeps the hold — never counted as zero. The same request ID never sends
twice. No tenant or owner right means refuse. No external calls — rules only.
Admission returns two typed fields: reserved_cents (whole cents, rounded up,
for the database hold) and upper_bound_micro_usd (exact micro-USD, never
rounded, for the transport). No field holds a value of the other unit.
"""

from dataclasses import dataclass
from datetime import date

# DeepSeek peak price per 1M tokens (PILOT-DELIVERY 24 Dec 04:15 / 04:12)
# input 0.30 USD / 1M tokens = 3/10 micro-USD per input token
# output 1.20 USD / 1M tokens = 12/10 micro-USD per output token
DEEPSEEK_INPUT_NUM = 3          # tenths of a micro-USD per input token
DEEPSEEK_OUTPUT_NUM = 12        # tenths of a micro-USD per output token
DEEPSEEK_PRICE_DEN = 10
ALLOWED_MODELS = frozenset({'deepseek-flash'})
ALLOWED_CURRENCIES = frozenset({'USD'})
MAX_CONTEXT_TOKENS = 1_000_000  # input_tokens_estimate + output_tokens_estimate must fit context (matches SEND_CONTEXT_TOKENS=1_000_000 in F5 deepseek_strategy_transport.py:20)
MAX_OUTPUT_TOKENS = 4096        # output_tokens_estimate must not exceed 4096 (PILOT-DELIVERY)


class AdmissionError(Exception):
    """Strategy admission refused."""


@dataclass(frozen=True)
class Reservation:
    """Admitted reservation before a provider call."""
    request_id: str
    tenant_id: str
    model: str
    input_tokens_estimate: int
    output_tokens_estimate: int
    reserved_cents: int
    upper_bound_micro_usd: int
    period_start: date
    currency: str


@dataclass(frozen=True)
class Settlement:
    """Settlement after a provider call, from actual usage.

    excess_micro_usd reports actual cost above the hold; it is never hidden.
    """
    request_id: str
    tenant_id: str
    prompt_tokens: int
    completion_tokens: int
    actual_micro_usd: int
    held_micro_usd: int
    released_micro_usd: int
    excess_micro_usd: int
    period_start: date
    currency: str
    missing_usage: bool


@dataclass(frozen=True)
class HoldState:
    """Current hold state for a request ID."""
    request_id: str
    held_micro_usd: int
    settled: bool
    missing_usage: bool


def _is_valid_token_count(value) -> bool:
    """Token counts must be non-bool ints >= 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def peak_price_micro_usd(input_tokens: int, output_tokens: int) -> int:
    """Reserve at peak price in integer micro-USD, rounded up, never zero for
    any positive token count. input: 3/10 micro-USD per token, output: 12/10.
    """
    total_tenths = input_tokens * DEEPSEEK_INPUT_NUM + output_tokens * DEEPSEEK_OUTPUT_NUM
    return (total_tenths + DEEPSEEK_PRICE_DEN - 1) // DEEPSEEK_PRICE_DEN


def admit_reservation(
    tenant_id: str,
    request_id: str,
    model: str,
    input_tokens_estimate: int,
    output_tokens_estimate: int,
    period_start: date,
    currency: str,
    known_request_ids: set[str],
    *,
    has_tenant_right: bool,
    has_owner_right: bool,
) -> Reservation:
    """Admit a reservation at peak price inside the USD 100 cap.

    Raises AdmissionError on any refusal: no right, disallowed model or
    currency, invalid token counts, duplicate request ID, unknown price, or
    output token limit exceeded. Cap/settled/held are read from the locked
    snapshot_v1.budget row via postgres.py, not from caller-supplied totals.
    """
    if has_tenant_right is not True or has_owner_right is not True:
        raise AdmissionError('no_right')

    if model not in ALLOWED_MODELS:
        raise AdmissionError('model_not_allowed')

    if currency not in ALLOWED_CURRENCIES:
        raise AdmissionError('currency_not_allowed')

    if not _is_valid_token_count(input_tokens_estimate) or not _is_valid_token_count(output_tokens_estimate):
        raise AdmissionError('invalid_tokens')

    if input_tokens_estimate + output_tokens_estimate > MAX_CONTEXT_TOKENS:
        raise AdmissionError('context_exceeded')

    if output_tokens_estimate > MAX_OUTPUT_TOKENS:
        raise AdmissionError('output_tokens_exceeded')

    if request_id in known_request_ids:
        raise AdmissionError('duplicate_request_id')

    if input_tokens_estimate + output_tokens_estimate == 0:
        raise AdmissionError('price_unknown_not_free')

    peak_micro_usd = peak_price_micro_usd(input_tokens_estimate, output_tokens_estimate)
    reserved_cents = micro_usd_to_cents(peak_micro_usd)
    upper_bound_micro_usd = peak_micro_usd

    return Reservation(
        request_id=request_id,
        tenant_id=tenant_id,
        model=model,
        input_tokens_estimate=input_tokens_estimate,
        output_tokens_estimate=output_tokens_estimate,
        reserved_cents=reserved_cents,
        upper_bound_micro_usd=upper_bound_micro_usd,
        period_start=period_start,
        currency=currency,
    )


def settle_from_usage(
    request_id: str,
    tenant_id: str,
    prompt_tokens: int,
    completion_tokens: int,
    held_micro_usd: int,
    period_start: date,
    currency: str,
    *,
    usage_present: bool,
) -> Settlement:
    """Settle from actual prompt_tokens/completion_tokens.

    Missing usage keeps the hold — never zero, never released. Actual cost
    above the hold is reported in excess_micro_usd, never hidden.
    """
    if not _is_valid_token_count(prompt_tokens) or not _is_valid_token_count(completion_tokens):
        raise AdmissionError('invalid_tokens')

    if currency not in ALLOWED_CURRENCIES:
        raise AdmissionError('currency_not_allowed')

    if held_micro_usd < 0:
        raise AdmissionError('invalid_amount')

    if not usage_present:
        return Settlement(
            request_id=request_id,
            tenant_id=tenant_id,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            actual_micro_usd=0,
            held_micro_usd=held_micro_usd,
            released_micro_usd=0,
            excess_micro_usd=0,
            period_start=period_start,
            currency=currency,
            missing_usage=True,
        )

    actual_micro_usd = peak_price_micro_usd(prompt_tokens, completion_tokens)
    released_micro_usd = max(0, held_micro_usd - actual_micro_usd)
    excess_micro_usd = max(0, actual_micro_usd - held_micro_usd)

    return Settlement(
        request_id=request_id,
        tenant_id=tenant_id,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        actual_micro_usd=actual_micro_usd,
        held_micro_usd=held_micro_usd,
        released_micro_usd=released_micro_usd,
        excess_micro_usd=excess_micro_usd,
        period_start=period_start,
        currency=currency,
        missing_usage=False,
    )


def hold_state(request_id: str, held_micro_usd: int, settled: bool) -> HoldState:
    """Return hold state for a request ID."""
    return HoldState(
        request_id=request_id,
        held_micro_usd=held_micro_usd,
        settled=settled,
        missing_usage=(held_micro_usd > 0 and not settled),
    )


def micro_usd_to_cents(micro_usd: int) -> int:
    """Round a micro-USD amount up to cents (1 cent = 10_000 micro-USD).

    Returns the ceiling of micro_usd / 10000, never zero for positive values.
    Raises ValueError for non-int, bool, zero or negative amounts: returning 0
    would mean "free" and silently admit a reservation.
    """
    if not isinstance(micro_usd, int) or isinstance(micro_usd, bool) or micro_usd <= 0:
        raise ValueError('micro_usd must be a positive int')
    return (micro_usd + 10_000 - 1) // 10_000


def inputs_for_d10() -> dict:
    """Exact inputs D10 must supply for strategy admission.

    Returns the required fields and their types/constraints.
    """
    return {
        'tenant_id': 'str — verified tenant identifier',
        'request_id': 'str — unique per call, never reused',
        'model': "str — must be 'deepseek-flash' (allowed route only)",
        'input_tokens_estimate': 'int >= 0 — estimated prompt tokens (bool rejected)',
        'output_tokens_estimate': 'int >= 0 — estimated completion tokens (bool rejected)',
        'period_start': 'date — first of month, >= 2000',
        'currency': "str — must be 'USD'",
        'known_request_ids': 'set[str] — request IDs already admitted; duplicates refused',
        'has_tenant_right': 'bool — verified tenant binding',
        'has_owner_right': 'bool — verified owner authorization',
        'usage_present': 'bool — whether the provider returned usage',
    }
