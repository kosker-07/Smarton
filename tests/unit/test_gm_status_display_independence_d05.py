"""D05: latest-work status and independently approved display are not same-job evidence.

Synthetic reader-boundary rows, real repositories, real DTO validation and
with_display. No SQL, external provider, credential or customer identity.
"""
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import TestCase, mock

from internal.runtime.gm_final_status_repository import (
    GMFinalStatusRepository, with_display,
)
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository


def _status(state):
    return {"kind": "GM_FINAL_STATUS", "state": state,
            "generationAuthorized": False, "executionAuthorized": False}


def _local(text):
    return {"tr": text, "en": text}


def _draft(objective):
    return {
        "kind": "GM_FINAL_DRAFT", "generationAuthorized": False,
        "executionAuthorized": False,
        "strategy": {
            "objective": _local(objective),
            "recommendations": [{
                "title": _local("Review"), "rationale": _local("Measure first"),
                "channel": "website", "proposed_work": "research",
                "metric": "sessions", "horizon": "next_7_days", "priority": "low",
            }],
            "limitations": [_local("No new spending")],
        },
    }


class LatestWorkAndDisplayD05(TestCase):
    def setUp(self):
        self.digest = bytes(32)
        self.status_reader = GMFinalStatusRepository(None, expected_database="fixture")
        self.draft_reader = GMCustomerDraftRepository(
            None, expected_database="fixture", accepted_display=True)
        self.work = "A"
        self.status_state = "ACCEPTED_CURRENT"
        self.approved_display = "A"
        self.drafts = {"A": _draft("Historical objective"),
                       "B": _draft("New objective")}
        self.status_reads = []
        self.display_reads = []
        status_patch = mock.patch.object(self.status_reader, "_checked", self._checked)
        draft_patch = mock.patch.object(self.draft_reader, "_call", self._display_rows)
        status_patch.start()
        draft_patch.start()
        self.addCleanup(status_patch.stop)
        self.addCleanup(draft_patch.stop)

    @contextmanager
    def _checked(self):
        def execute(query, params):
            self.assertEqual(query, "SELECT * FROM snapshot_v1.read_gm_final_customer_status(%s)")
            self.assertEqual(params, (self.digest,))
            self.status_reads.append(self.work)
            return SimpleNamespace(fetchall=lambda: [(200, _status(self.status_state))])
        yield SimpleNamespace(execute=execute)

    def _display_rows(self, digest):
        self.assertEqual(digest, self.digest)
        self.display_reads.append(self.approved_display)
        if self.approved_display is None:
            return [(404, {})]
        return [(200, self.drafts[self.approved_display])]

    def _read_status(self):
        return with_display(self.status_reader.latest(self.digest),
                            self.draft_reader, self.digest)

    def test_same_public_responses_after_new_work_becomes_current(self):
        status_a = self._read_status()
        self.work = "B"  # B is accepted-current before the independent draft read.
        display_a = self.draft_reader.latest(self.digest)
        status_b = self._read_status()
        self.assertEqual(self.status_reads, ["A", "B"])
        self.assertEqual(self.display_reads, ["A"])
        self.assertEqual((status_a.status, status_a.body), (200, _status("ACCEPTED_CURRENT")))
        self.assertEqual((status_b.status, status_b.body), (status_a.status, status_a.body))
        self.assertEqual((display_a.status, display_a.body), (200, self.drafts["A"]))
        self.assertNotEqual(display_a.body, self.drafts["B"])
        # Identical public status DTOs cannot identify which approved draft was read.
        self.assertEqual(set(status_b.body), {"kind", "state", "generationAuthorized",
                                             "executionAuthorized"})
        self.assertEqual(set(display_a.body), {"kind", "strategy", "generationAuthorized",
                                               "executionAuthorized"})

    def test_stale_status_showing_approved_a_never_promotes_b(self):
        self.work = "B"
        self.status_state = "ACCEPTED_STALE"
        shown = self._read_status()
        self.assertEqual((shown.status, shown.body), (200, _status("ACCEPTED_SHOWN")))
        self.assertEqual(self.status_reads, ["B"])
        self.assertEqual(self.display_reads, ["A"])
        self.assertEqual(self.draft_reader.latest(self.digest).body, self.drafts["A"])

    def test_pending_b_does_not_hide_independently_approved_a(self):
        self.work = "B"
        self.status_state = "REQUEST_PENDING"
        pending = self._read_status()
        self.assertEqual((pending.status, pending.body), (200, _status("REQUEST_PENDING")))
        self.assertEqual(self.display_reads, [])
        self.assertEqual(self.draft_reader.latest(self.digest).body, self.drafts["A"])

    def test_missing_approval_does_not_create_shown_status(self):
        self.work = "B"
        self.status_state = "ACCEPTED_STALE"
        self.approved_display = None
        stale = self._read_status()
        self.assertEqual((stale.status, stale.body), (200, _status("ACCEPTED_STALE")))
        self.assertEqual(self.draft_reader.latest(self.digest).status, 404)
