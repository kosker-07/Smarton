"""TRN-09 offline exercise: plan, assignment, review, revision for one made-up campaign.

Synthetic fixtures only: one made-up campaign carried through four stages
(plan -> assignment -> review -> revision). No model call, no customer data,
no external action, no publish. Fixture: internal/queue/trn09-fixture.json.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

FIXTURE_PATH = Path(__file__).resolve().with_name('trn09-fixture.json')
STAGES = ('plan', 'assignment', 'review', 'revision')


def _hash(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return sha256(canonical.encode('utf-8')).hexdigest()


def load_fixture() -> dict:
    """Load the TRN-09 synthetic fixture (made-up campaign)."""
    with FIXTURE_PATH.open('r', encoding='utf-8') as handle:
        return json.load(handle)


def campaign() -> dict:
    """The one made-up campaign for this exercise (clearly synthetic)."""
    return load_fixture()['campaign']


def plan(campaign: dict) -> dict:
    """Stage 1: plan envelope for one campaign, with a deterministic plan hash."""
    if not isinstance(campaign, dict):
        raise ValueError('campaign required')
    envelope = {
        'stage': 'plan',
        'campaign_id': campaign['campaign_id'],
        'tenant': campaign['tenant'],
        'objective': campaign['objective'],
        'channels': list(campaign['channels']),
        'date_range': list(campaign['date_range']),
        'budget_cents': int(campaign['budget_cents']),
    }
    envelope['plan_hash'] = _hash(envelope)
    return envelope


def assign(plan_envelope: dict, owner: str) -> dict:
    """Stage 2: assignment. Campaign_id is the idempotency key; one lease per campaign."""
    if not isinstance(plan_envelope, dict) or 'plan_hash' not in plan_envelope:
        raise ValueError('plan envelope required')
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError('owner required')
    assignment = {
        'stage': 'assignment',
        'campaign_id': plan_envelope['campaign_id'],
        'plan_hash': plan_envelope['plan_hash'],
        'owner': owner.strip(),
        'generation': 1,
        'state': 'ASSIGNED',
    }
    assignment['assignment_hash'] = _hash(assignment)
    return assignment


def review(assignment: dict, reviewer: str, decision: str, originator: str) -> dict:
    """Stage 3: independent review. Reviewer != originator (no self-approval).

    decision must be ACCEPTED or REVISION_REQUESTED. A non-ACCEPTED decision leaves
    the campaign in REVIEW_PENDING; there is no auto-promotion.
    """
    if not isinstance(assignment, dict) or assignment.get('state') != 'ASSIGNED':
        raise ValueError('assigned campaign required')
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError('reviewer required')
    if decision not in ('ACCEPTED', 'REVISION_REQUESTED'):
        raise ValueError("decision must be ACCEPTED or REVISION_REQUESTED")
    if reviewer.strip() == originator.strip():
        raise ValueError('reviewer cannot be the originator (no self-approval)')
    review_env = {
        'stage': 'review',
        'campaign_id': assignment['campaign_id'],
        'assignment_hash': assignment['assignment_hash'],
        'reviewer': reviewer.strip(),
        'decision': decision,
        'originator': originator.strip(),
    }
    review_env['review_hash'] = _hash(review_env)
    return review_env


def revise(assignment: dict, revision_note: str, version: int) -> dict:
    """Stage 4: revision. New generation referencing the prior assignment hash."""
    if not isinstance(assignment, dict) or assignment.get('state') != 'ASSIGNED':
        raise ValueError('assigned campaign required')
    if not isinstance(revision_note, str) or not revision_note.strip():
        raise ValueError('revision_note required')
    if type(version) is not int or version < 1:
        raise ValueError('version must be a positive int')
    revision = {
        'stage': 'revision',
        'campaign_id': assignment['campaign_id'],
        'prior_assignment_hash': assignment['assignment_hash'],
        'generation': version,
        'note': revision_note.strip(),
        'state': 'REVIEW_PENDING',
    }
    revision['revision_hash'] = _hash(revision)
    return revision


@dataclass(frozen=True)
class Trn09Exercise:
    """Result of running all four TRN-09 stages for the made-up campaign."""

    plan: dict
    assignment: dict
    review: dict
    revision: dict


def exercise(owner: str = 'synthetic-gm', reviewer: str = 'synthetic-a15') -> Trn09Exercise:
    """Run plan -> assignment -> review -> revision for the made-up campaign.

    The review requests a revision (demonstrating the revision stage) so no
    campaign is auto-promoted. No model call is made at any stage.
    """
    camp = campaign()
    plan_env = plan(camp)
    assignment = assign(plan_env, owner)
    review_env = review(assignment, reviewer, 'REVISION_REQUESTED', owner)
    fixture = load_fixture()
    revision = revise(assignment, fixture['revision']['note'], fixture['revision']['version'])
    return Trn09Exercise(plan=plan_env, assignment=assignment, review=review_env, revision=revision)


__all__ = [
    'STAGES',
    'Trn09Exercise',
    'assign',
    'campaign',
    'exercise',
    'load_fixture',
    'plan',
    'review',
    'revise',
]
