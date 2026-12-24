"""Offline tests for TRN-09: plan, assignment, review, revision for one made-up campaign.

Synthetic fixture only. No model call, no customer data, no external action.
Test IDs: T35 (plan), T36 (assignment), T37 (review), T38 (revision).
Authored only; local execution denied — Ops runs GitHub Actions on exact SHA.
"""

import unittest

from internal.queue.trn09 import (
    STAGES,
    Trn09Exercise,
    assign,
    campaign,
    exercise,
    load_fixture,
    plan,
    review,
    revise,
)


class Trn09PlanTests(unittest.TestCase):
    # T35: plan stage for one made-up campaign
    def test_plan_envelope_matches_fixture(self):
        env = plan(campaign())
        self.assertEqual(env['stage'], 'plan')
        self.assertEqual(env['campaign_id'], 'trn09-synthetic-2026-02')
        self.assertEqual(env['tenant'], 'synthetic-tenant-trn09')
        self.assertEqual(env['objective'], 'clear synthetic seasonal stock')
        self.assertEqual(env['channels'], ['email', 'web'])
        self.assertEqual(env['date_range'], ['2026-02-01', '2026-02-28'])
        self.assertEqual(env['budget_cents'], 0)

    def test_plan_hash_is_deterministic(self):
        env_a = plan(campaign())
        env_b = plan(campaign())
        self.assertEqual(env_a['plan_hash'], env_b['plan_hash'])
        self.assertEqual(len(env_a['plan_hash']), 64)

    def test_plan_rejects_non_dict(self):
        with self.assertRaises(ValueError):
            plan('not-a-dict')

    def test_stages_are_exactly_four(self):
        self.assertEqual(STAGES, ('plan', 'assignment', 'review', 'revision'))


class Trn09AssignmentTests(unittest.TestCase):
    # T36: assignment/lease for one campaign
    def setUp(self):
        self.env = plan(campaign())

    def test_assignment_links_plan_and_owner(self):
        assignment = assign(self.env, 'synthetic-gm')
        self.assertEqual(assignment['stage'], 'assignment')
        self.assertEqual(assignment['campaign_id'], self.env['campaign_id'])
        self.assertEqual(assignment['plan_hash'], self.env['plan_hash'])
        self.assertEqual(assignment['owner'], 'synthetic-gm')
        self.assertEqual(assignment['generation'], 1)
        self.assertEqual(assignment['state'], 'ASSIGNED')

    def test_assignment_hash_is_deterministic(self):
        a = assign(self.env, 'synthetic-gm')
        b = assign(self.env, 'synthetic-gm')
        self.assertEqual(a['assignment_hash'], b['assignment_hash'])

    def test_assignment_rejects_blank_owner(self):
        with self.assertRaises(ValueError):
            assign(self.env, '   ')

    def test_assignment_rejects_invalid_plan(self):
        with self.assertRaises(ValueError):
            assign({'stage': 'plan'}, 'synthetic-gm')


class Trn09ReviewTests(unittest.TestCase):
    # T37: independent review gate
    def setUp(self):
        self.env = plan(campaign())
        self.assignment = assign(self.env, 'synthetic-gm')

    def test_review_accepted_by_different_reviewer(self):
        result = review(self.assignment, 'synthetic-a15', 'ACCEPTED', 'synthetic-gm')
        self.assertEqual(result['stage'], 'review')
        self.assertEqual(result['decision'], 'ACCEPTED')
        self.assertEqual(result['reviewer'], 'synthetic-a15')
        self.assertEqual(result['originator'], 'synthetic-gm')

    def test_review_revision_requested_leaves_pending(self):
        result = review(self.assignment, 'synthetic-a15', 'REVISION_REQUESTED', 'synthetic-gm')
        self.assertEqual(result['decision'], 'REVISION_REQUESTED')

    def test_self_review_rejected(self):
        with self.assertRaises(ValueError):
            review(self.assignment, 'synthetic-gm', 'ACCEPTED', 'synthetic-gm')

    def test_blank_reviewer_rejected(self):
        with self.assertRaises(ValueError):
            review(self.assignment, '  ', 'ACCEPTED', 'synthetic-gm')

    def test_invalid_decision_rejected(self):
        with self.assertRaises(ValueError):
            review(self.assignment, 'synthetic-a15', 'PUBLISH', 'synthetic-gm')

    def test_unassigned_assignment_rejected(self):
        bad = dict(self.assignment, state='CANCELLED')
        with self.assertRaises(ValueError):
            review(bad, 'synthetic-a15', 'ACCEPTED', 'synthetic-gm')


class Trn09RevisionTests(unittest.TestCase):
    # T38: revision stage referencing prior assignment
    def setUp(self):
        self.env = plan(campaign())
        self.assignment = assign(self.env, 'synthetic-gm')

    def test_revision_references_prior_assignment(self):
        revision = revise(self.assignment, 'synthetic revision: adjust channel mix', 2)
        self.assertEqual(revision['stage'], 'revision')
        self.assertEqual(revision['campaign_id'], self.assignment['campaign_id'])
        self.assertEqual(revision['prior_assignment_hash'], self.assignment['assignment_hash'])
        self.assertEqual(revision['generation'], 2)
        self.assertEqual(revision['state'], 'REVIEW_PENDING')

    def test_revision_hash_is_deterministic(self):
        a = revise(self.assignment, 'note', 2)
        b = revise(self.assignment, 'note', 2)
        self.assertEqual(a['revision_hash'], b['revision_hash'])

    def test_revision_requires_positive_version(self):
        with self.assertRaises(ValueError):
            revise(self.assignment, 'note', 0)
        with self.assertRaises(ValueError):
            revise(self.assignment, 'note', -1)

    def test_blank_note_rejected(self):
        with self.assertRaises(ValueError):
            revise(self.assignment, '   ', 2)


class Trn09ExerciseTests(unittest.TestCase):
    def test_exercise_runs_all_four_stages(self):
        result = exercise()
        self.assertIsInstance(result, Trn09Exercise)
        self.assertEqual(result.plan['stage'], 'plan')
        self.assertEqual(result.assignment['stage'], 'assignment')
        self.assertEqual(result.review['stage'], 'review')
        self.assertEqual(result.review['decision'], 'REVISION_REQUESTED')
        self.assertEqual(result.revision['stage'], 'revision')
        self.assertEqual(result.revision['prior_assignment_hash'],
                         result.assignment['assignment_hash'])

    def test_fixture_version_and_shape(self):
        fixture = load_fixture()
        self.assertEqual(fixture['exercise'], 'TRN-09')
        self.assertEqual(fixture['version'], 1)
        self.assertEqual(fixture['originator'], 'synthetic-gm')
        self.assertEqual(fixture['reviewer'], 'synthetic-a15')
        self.assertEqual(fixture['revision']['version'], 2)


if __name__ == '__main__':
    unittest.main()
