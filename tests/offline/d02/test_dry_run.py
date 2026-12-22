import json
import unittest

from internal.contracts.dry_run import status


READY = dict(access="ALLOW", metrics="READY", strategy="GPT_DRAFT",
             review="A15_PASS", budget="ALLOW")


def wire(decisions, **changes):
    message = dict(version=1, simulation=True, decisions=decisions)
    message.update(changes)
    return json.dumps(message, sort_keys=True)


class ContractTests(unittest.TestCase):
    def test_complete_unordered_summary(self):
        self.assertEqual(status(wire(READY)), "DRY_RUN_READY")

    def test_stop_prefixes(self):
        prefix = {}
        for gate, reasons in [("access", ["DENY"]),
                              ("metrics", ["RECONNECT", "DENIED", "UNKNOWN", "STALE"]),
                              ("strategy", ["UNAVAILABLE", "INVALID"]),
                              ("review", ["REJECTED", "UNVERIFIED"]),
                              ("budget", ["BLOCK"])]:
            for reason in reasons:
                with self.subTest(reason=reason):
                    self.assertEqual(status(wire({**prefix, gate: reason})), "BLOCKED")
            prefix[gate] = READY[gate]

    def test_no_skipped_gate(self):
        for gate in READY:
            with self.subTest(gate=gate), self.assertRaises(ValueError):
                status(wire({k: v for k, v in READY.items() if k != gate}))

    def test_no_stale_or_extra_data(self):
        for decisions in [dict(READY, access="DENY"), dict(READY, review="REJECTED"),
                          dict(access="DENY", data=[]), dict(READY, extra=True)]:
            with self.assertRaises(ValueError):
                status(wire(decisions))

    def test_unknown_strategy_and_self_review(self):
        for decisions in [dict(READY, strategy="OTHER"), dict(READY, review="GM_PASS")]:
            with self.assertRaises(ValueError):
                status(wire(decisions))

    def test_exact_version_and_simulation(self):
        for change in [dict(version=v) for v in (True, 1.0, 2, "1")] + [
                dict(simulation=False), dict(simulation=1), dict(data=[])]:
            with self.assertRaises(ValueError):
                status(wire(READY, **change))

    def test_duplicate_and_malformed_json(self):
        for raw in ["{", "null", wire([]), wire(READY).replace(
                '"budget":', '"budget":"BLOCK","budget":')]:
            with self.assertRaises(ValueError):
                status(raw)
