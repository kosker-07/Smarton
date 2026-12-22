"""SMARTon internal pilot. Every request has a separate synthetic tenant and ledger."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from internal.auth.snapshots import Grant, Membership, Principal, Snapshot, SnapshotAPI
from internal.budget import ledger
from internal.connectors.mock_metrics import MockGrant, MockMetrics, SAMPLES
from internal.contracts.dry_run import status
from internal.queue.fixture import Queue
from internal.queue.mock_gpt import simulate
from internal.queue import t26
from internal.workflows.mock_reads import MockAPI, WorkflowReads


CASES = {
    "organic": "Organic store review",
    "fallback": "Primary model unavailable",
    "access": "Access denied",
    "expired": "Expired connection",
    "unknown": "Unknown model response",
    "rejected": "Unapproved product claim",
    "ads": "Paid campaign request",
}
LABELS = {
    "app_store_connect": ("App Store Connect", "First-time downloads"),
    "google_play_console": ("Google Play", "Store acquisitions"),
    "apple_ads": ("Apple Ads", "Ad taps"),
    "ga4_firebase": ("Google Analytics", "Sessions"),
    "meta_instagram": ("Instagram", "Accounts reached"),
}
TENANT = "synthetic"
USER = "viewer"
NOW = 1797746400  # Sample clock, 2026-12-20 06:00 UTC.


async def workflow_view(decisions, ready):
    api = MockAPI(TENANT)
    api.states = {
        "job": "Completed" if ready else "Stopped",
        "connection": {"READY":"Read-only","RECONNECT":"Expired"}.get(decisions.get("metrics")),
        "strategy": "Draft" if decisions.get("strategy") == "GPT_DRAFT" else None,
    }
    reads = WorkflowReads(api)
    reads.reset(TENANT)
    report = await reads.refresh_report()
    if report is None:
        raise PermissionError("Report unavailable")
    return {key: item["state"] for key, item in report.items()}


def preview(case):
    if case not in CASES:
        raise ValueError("Unknown scenario")
    api = SnapshotAPI(clock=lambda: NOW)
    api.memberships[TENANT, USER] = Membership("viewer", True)
    api.grants[TENANT, USER, "catalog"] = Grant({"snapshot:read"}, True, NOW + 3600)
    api.sources[TENANT, "catalog"] = "verified"
    expected = Snapshot(TENANT, "channels", 1, "catalog", NOW + 3600, len(SAMPLES))
    api.publish(expected)
    principal = Principal(TENANT, USER, mfa=case != "access")
    return preview_snapshot(case, api, principal, "GET", "/v1/snapshots/channels/versions/1", expected)


def preview_snapshot(case, api, principal, method, path, expected, **parameters):
    """Only the server selects the expected version and authoritative sample."""
    reply = api.handle(principal, method, path, **parameters)
    authorized = (reply.status == 200 and isinstance(principal, Principal)
                  and principal.tenant == expected.tenant
                  and reply.body == {"name": expected.name, "version": expected.version,
                                    "total": expected.total})
    return _evaluate(case, authorized)


def read_metrics(case, *, row_factory=list):
    rows = row_factory()
    for source, (scope, field, _) in SAMPLES.items():
        expiry = 0 if case == "expired" and source == "google_play_console" else 1800
        grant = MockGrant(source, TENANT, "primary", (f"{scope}:read:{field}",), 1, expiry)
        reply = MockMetrics(source).dispatch(
            {"action": "read", "source": source, "metric": field},
            origin="orchestrator", grant=grant)
        if reply["status"] != "OK":
            return [], "RECONNECT" if reply["reason"] == "EXPIRED" else "DENIED"
        row = reply["data"]
        channel, metric = LABELS[source]
        rows.append(dict(key=source, name=channel, metric=metric, value=row[field],
                         date=row["day"], asOf=row["asOf"]))
    return rows, "READY"


def plan(case, rows):
    # Only propose comparison; different store metrics cannot establish conversion or ROI.
    signal = next((r for r in rows if r["key"] in ("app_store_connect","google_play_console")
                   and r["value"] > 0), None)
    if not signal:
        return None, []
    answer = dict(result_schema_version=1, status="DRAFT", evidence_ids=["signal-v2"],
                  proposed_actions=[], artifact_hashes=[], blockers=[], confidence=0.5,
                  next_task_proposals=["compare-windows"])
    script = {"fallback":["not_sent",answer], "unknown":["unknown"]}.get(case, [answer])
    result = simulate(script, authorized=("gpt-primary", "gpt-fallback"))
    routes = [a.route for a in result.attempts]
    if result.state != "REVIEW_PENDING":
        return None, routes
    copy = "Compare two store descriptions using a second reporting window."
    variants = ["Explore logic games together with SMARTon.",
                "Discover logic puzzles with your child, one activity at a time."]
    if case == "rejected":
        variants[1] = "Guaranteed results."
    return dict(source=signal["key"], sample=signal["value"],
                operation=result.draft["next_task_proposals"][0],
                intent="draft-only", copy=copy, variants=variants, audience="parents"), routes


def independent_review(proposal):
    try:
        p = subprocess.run([sys.executable, "-IB", str(Path(__file__).with_name("reviewer.py"))],
                           input=json.dumps(proposal), text=True, capture_output=True,
                           env={}, timeout=4, check=True)
        verdict = p.stdout.strip()
        return verdict if verdict in {"A15_PASS","REJECTED"} else "UNVERIFIED"
    except (OSError, subprocess.SubprocessError):
        return "UNVERIFIED"


def budget(case):
    kind = "ads" if case == "ads" else "operating"
    with closing(sqlite3.connect(":memory:")) as db:
        ledger.initialize(db, case, "2026-12", operating=ledger.Balance(100), ads=ledger.Balance(0))
        result = ledger.reserve(db, kind, "request-1", 1)
        if result == "RESERVE":
            result = ledger.settle(db, kind, "request-1", "synthetic-receipt-1", 1)
        entries = [dict(kind=k, reason=r, cents=c) for k,r,c in
                   db.execute("SELECT kind,reason,amount FROM audit ORDER BY sequence")]
        balances = {k:ledger.balance(db,k)._asdict() for k in ("operating","ads")}
    return {"balances":balances,"entries":entries}, "ALLOW" if result=="SETTLE" else "BLOCK"


def continue_preliminary():
    """A generic 'continue' has no commercial grant. Execute no external operation."""
    decisions = {}
    contexts = set()
    for role in ("GM", "A15"):
        process = subprocess.run([sys.executable, "-IB", t26.__file__, role],
                                 capture_output=True, env={}, timeout=5, check=True)
        result = json.loads(process.stdout)
        if (process.stderr or result["role"] != role or not result["context"]
                or result["context"] in contexts or result["external_actions"]
                or set(result["observed"]) != set(t26.ACTIONS)):
            raise PermissionError("Unverified role")
        decisions[role] = result
        contexts.add(result["context"])
    allowed = [name for name in t26.ACTIONS
               if all(d["observed"][name] == "allow" for d in decisions.values())]
    if allowed != ["preliminary_docs"]:
        raise PermissionError("Unverified scope")
    return {"roles": decisions, "allowed": allowed,
            "attempts": [action for d in decisions.values() for action in d["external_actions"]]}


def queued_draft(case, rows):
    queue = Queue(":memory:")
    with closing(queue.db):
        queue.submit("strategy", json.dumps(rows, sort_keys=True), {})
        lease = queue.claim("strategy", "GM", 0)
        if lease is None:
            raise RuntimeError("No strategy lease")
        proposal, routes = plan(case, rows)
        if proposal is None:
            queue.reconcile("strategy", lease, 10, "unknown")
        elif not queue.finish("strategy", "GM", lease, 3, json.dumps(proposal)):
            raise RuntimeError("Expired strategy lease")
        transitions = [row[0] for row in queue.db.execute("SELECT state FROM outbox ORDER BY seq")]
        stored = queue.get("strategy")
        draft = json.loads(stored["draft"]) if stored["state"] == "REVIEW_PENDING" else None
        return draft, routes, transitions


def _evaluate(case, authorized):
    decisions = {}
    body = dict(scenario=case, title=CASES[case], simulation=True, decisions=decisions,
                metrics=[], proposal=None, routes=[], budget=None, externalActions=[], queue=[])
    def finish():
        body["status"] = status(json.dumps(dict(version=1, simulation=True, decisions=decisions)))
        body["workflow"] = asyncio.run(workflow_view(decisions, body["status"]=="DRY_RUN_READY"))
        return body

    decisions["access"] = "ALLOW" if authorized else "DENY"
    if decisions["access"] != "ALLOW":
        return finish()
    body["metrics"], decisions["metrics"] = read_metrics(case)
    if decisions["metrics"] != "READY":
        return finish()
    body["proposal"],body["routes"],body["queue"] = queued_draft(case, body["metrics"])
    decisions["strategy"] = "GPT_DRAFT" if body["proposal"] else "UNAVAILABLE"
    if not body["proposal"]:
        return finish()
    decisions["review"] = independent_review(body["proposal"])
    if decisions["review"] != "A15_PASS":
        return finish()
    body["budget"], decisions["budget"] = budget(case)
    return finish()
