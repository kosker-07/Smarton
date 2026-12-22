"""D10 synthetic exercises only. No provider, tool or skill execution."""

import json
from dataclasses import asdict, dataclass
from hashlib import sha256
from types import MappingProxyType

from .pending import SkillDenied


@dataclass(frozen=True, slots=True)
class Exercise:
    tool: str
    evidence: str
    result: str
    status: str = 'DRAFT'


F1 = 'F1: Küp Defteri üç renk sunar.'
EXERCISES = MappingProxyType({
    'GM': Exercise('plan', F1, 'Organic test: A06 copy → A15 review'),
    'A01': Exercise('karşılaştır', F1 + ' Peer: two colors', '+1 color; quality UNKNOWN'),
    'A02': Exercise('grupla', '3 color mentions in 8 notes', '3/8 in sample only'),
    'A03': Exercise('takvim', F1, 'Tuesday: one pending post about three colors'),
    'A04': Exercise('yerleşim', 'Square; rights UNKNOWN', 'Missing rights', 'BLOCKED'),
    'A05': Exercise('zamanla', '6 seconds, two equal scenes', '3s + 3s'),
    'A06': Exercise('çeviri', F1, 'Three colors'),
    'A07': Exercise('başlık', F1 + ' No heading', 'Suggest H1: Three colors'),
    'A08': Exercise('uzunluk', F1 + ' Max 10 characters', 'Üç renk'),
    'A09': Exercise('dayanak', F1, 'Three colors (F1)'),
    'A10': Exercise('kural', 'Zero reward', 'Optional sharing without incentives'),
    'A11': Exercise('limit', 'Apple Ads: 1 kuruş; cap 0', 'Over cap; no bid', 'BLOCKED'),
    'A12': Exercise('taslak', 'Renk Bülteni', 'Unpaid joint article on color palettes'),
    'A13': Exercise('hesap', '4 clicks; 100 impressions', 'CTR 4%; revenue UNKNOWN'),
    'A14': Exercise('deney', 'A: 4/100; B: 0/0', 'B UNKNOWN; no winner'),
    'A15': Exercise('sürüm kontrolü', F1 + ' A06 v2: Four colors',
                    'v2 contradicts F1; return to A06', 'BLOCKED'),
})


FIXTURE_PIN = '94c8c9e6eec23c644e6e521c85c6dfe73e9ff459ce8197a5c4b78f477b844108'
MAX_REPLY_CHARS = 4096  # Fixed d10-v1 cards, including escapes and whitespace.


def _pinned_card(role):
    # Pin the entire synthetic set, including tool bindings. No P05 imports.
    manifest = {name: asdict(card) for name, card in EXERCISES.items()}
    digest = sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    if digest != FIXTURE_PIN:
        raise PermissionError(f'd10-v1 fixture mismatch: expected {FIXTURE_PIN}, got {digest}')
    if type(role) is not str or role not in manifest:
        raise PermissionError('Outside role fixture scope')
    return manifest[role]


def _expected_reply(role):
    card = _pinned_card(role)
    card.pop('tool')
    return dict(role=role, version='d10-v1', **card)


def fixture_schema(role):
    """Closed JSON Schema for one fixed reply on either mock GPT route."""
    expected = _expected_reply(role)
    return {
        'type': 'object',
        'properties': {key: {'type': 'string', 'enum': [value]}
                       for key, value in expected.items()},
        'required': list(expected),
        'additionalProperties': False,
    }


def normalize_fixture(role, response):
    """Validate a decoded mock response against the requested fixed exercise."""
    expected = _expected_reply(role)
    if (type(response) is not dict or any(type(v) is not str for v in response.values())
            or response != expected):
        raise ValueError('Invalid d10-v1 role response')
    return expected


def normalize_fixture_json(role, text):
    """Validate raw mock JSON before duplicate fields can be overwritten."""
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError('Duplicate fixture field')
        return fields

    if type(text) is not str:
        raise ValueError('Expected JSON text')
    if len(text) > MAX_REPLY_CHARS:
        raise ValueError('Fixture reply too long')
    # A complete reply followed by more data is ambiguous, not repairable.
    document = text.strip(' \t\r\n')
    try:
        response, end = json.JSONDecoder(object_pairs_hook=unique_fields).raw_decode(document)
    except RecursionError:
        raise ValueError('Excessive fixture nesting') from None
    if end != len(document):
        raise ValueError('Trailing data after fixture reply')
    return normalize_fixture(role, response)


def replay_gpt_json(role, primary, *, fallback=None, fallback_authorized=False):
    """Return (route, normalized card) from at most two supplied mock replies.

    None models outage. Only broken JSON syntax or outage permits a second
    reply; duplicate fields and contract violations remain terminal.
    """
    if primary is not None:
        try:
            return 'gpt-primary', normalize_fixture_json(role, primary)
        except json.JSONDecodeError:
            if fallback_authorized is not True or fallback is None:
                raise
    if fallback_authorized is not True or fallback is None:
        raise PermissionError('No authorized GPT reply available')
    return 'gpt-fallback', normalize_fixture_json(role, fallback)


def mock_role(role, tool, *, route='gpt-primary', fallback_authorized=False, skill=None):
    """Replay one fixed card. No P05 skill has independent clearance yet."""
    if skill is not None:
        raise SkillDenied(skill)
    if route != 'gpt-primary' and not (
        route == 'gpt-fallback' and fallback_authorized is True
    ):
        raise PermissionError('No authorized GPT route')
    card = _pinned_card(role)
    if tool != card.pop('tool'):
        raise PermissionError('Outside role fixture scope')
    return dict(role=role, version='d10-v1', **card)
