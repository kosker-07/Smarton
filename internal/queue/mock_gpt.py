"""D09 synthetic v1. No network, real clock, dispatch or approval path."""

from copy import deepcopy
from dataclasses import dataclass


@dataclass(frozen=True)
class Attempt:
    route: str
    second: int
    units: int


@dataclass
class Result:
    state: str
    attempts: list[Attempt]
    draft: dict | None = None


def validate(reply):
    # Policy violations must never be sent to a repair route.
    if type(reply) is not dict:
        return 'repair'
    fixed = dict(status='DRAFT', evidence_ids=['signal-v2'], proposed_actions=[],
                 artifact_hashes=[], blockers=[], next_task_proposals=['compare-windows'])
    if reply.keys() - fixed.keys() - {'confidence', 'result_schema_version'}:
        return 'BLOCKED'
    if any(reply[key] != value for key, value in fixed.items() if key in reply):
        return 'BLOCKED'
    version = reply.get('result_schema_version')
    confidence = reply.get('confidence')
    if (not fixed.keys() <= reply.keys() or type(version) is not int or version != 1
            or type(confidence) not in (int, float) or not 0 <= confidence <= 1):
        return 'repair'
    return 'REVIEW_PENDING'


def simulate(replies, *, authorized=('gpt-primary',), reserve=4, second=0):
    """Consume scripted replies only after authorization. Unknown sends stop retries."""
    attempts = []
    if type(reserve) is not int or not 0 <= reserve <= 4 or type(second) is not int or second < 0:
        return Result('BLOCKED', attempts)
    route = 'gpt-primary'
    script = iter(replies)
    for _ in range(2):
        if second >= 30:
            return Result('FAILED', attempts)
        if type(authorized) not in (tuple, list, set, frozenset) or route not in authorized or reserve < 2:
            return Result('BLOCKED', attempts)
        reply = next(script, 'unknown')
        if reply == 'not_sent':
            attempts.append(Attempt(route, second, 0))
            route = 'gpt-fallback'
            second += 2
            continue
        attempts.append(Attempt(route, second, 2))
        reserve -= 2
        if reply == 'unknown':
            return Result('UNKNOWN_EXTERNAL', attempts)
        state = validate(reply)
        if state == 'repair':
            route = 'gpt-repair'
            continue
        if state == 'BLOCKED':
            return Result(state, attempts)
        return Result(state, attempts, dict(deepcopy(reply), usage={'mock_units': 2}))
    return Result('FAILED', attempts)
