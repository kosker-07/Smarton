"""Synthetic end-to-end observations for the exact candidate checked out by CI."""
from dataclasses import replace
from hashlib import sha256
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import app
import engine
from internal.auth.snapshots import Grant, Membership, Principal, Snapshot, SnapshotAPI
from internal.connectors.mock_metrics import MockMetrics, measure_entries
from review.offline.w05 import check_delivery, check_isolation

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/offline/d12"))
from check_metrics_trace import normalize
from test_t26 import check_evidence


def head():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def evidence(label, payload):
    # Only allowlisted, synthetic observations. Never include environment or process logs.
    text = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    escaped = text.replace("%", "%25")
    if len(escaped) > 3800:
        raise ValueError(f"Split the {label} evidence before uploading it")
    print(f"\n::notice title=SMARTon {label}::{escaped}", flush=True)


class Integration(unittest.TestCase):
    def test_http_decisions(self):
        expected = {
            "organic": ("budget", "ALLOW"), "fallback": ("budget", "ALLOW"),
            "access": ("access", "DENY"), "expired": ("metrics", "RECONNECT"),
            "unknown": ("strategy", "UNAVAILABLE"), "rejected": ("review", "REJECTED"),
            "ads": ("budget", "BLOCK"),
        }
        self.assertEqual(set(engine.CASES), set(expected))
        outcomes = {}
        with ThreadingHTTPServer(("127.0.0.1", 0), app.Handler) as server:
            server.page = app.dashboard({})
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 2)
            try:
                def get(path):
                    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                    try:
                        connection.request("GET", path)
                        reply = connection.getresponse()
                        return reply.status, reply.read()
                    finally:
                        connection.close()

                code, page = get("/")
                self.assertEqual(code, 200)
                self.assertIn(b"Simulation only", page)
                self.assertIn(b"connect-src 'self'", page)
                self.assertEqual(get("/api/preview/missing")[0], 404)
                for name, (last, value) in expected.items():
                    code, raw = get("/api/preview/" + name)
                    self.assertEqual(code, 200, name)
                    run = json.loads(raw)
                    self.assertIs(run["simulation"], True)
                    self.assertEqual(run["externalActions"], [])
                    self.assertEqual(list(run["decisions"].items())[-1], (last, value))
                    ready = name in ("organic", "fallback")
                    self.assertEqual(run["status"], "DRY_RUN_READY" if ready else "BLOCKED")
                    self.assertEqual(run["workflow"]["job"], "Completed" if ready else "Stopped")
                    self.assertEqual(len(run["metrics"]), 0 if name in ("access", "expired") else 5)
                    if last in ("access", "metrics"):
                        self.assertEqual(run["queue"], [])
                    elif name == "unknown":
                        self.assertEqual(run["routes"], ["gpt-primary"])
                        self.assertEqual(run["queue"][-1], "UNKNOWN_EXTERNAL")
                    else:
                        self.assertEqual(run["queue"][-1], "REVIEW_PENDING")
                    if name == "fallback":
                        self.assertEqual(run["routes"], ["gpt-primary", "gpt-fallback"])
                    if last == "budget":
                        ledger = run["budget"]
                        self.assertEqual(ledger["balances"]["ads"], dict(cap=0, settled=0, held=0))
                        self.assertEqual([item["reason"] for item in ledger["entries"]],
                                         ["RESERVE", "SETTLE"] if ready else ["limit"])
                    else:
                        self.assertIsNone(run["budget"])
                    outcomes[name] = run["decisions"]
            finally:
                server.shutdown()
        evidence("HTTP", dict(sha=head(), decisions=outcomes))

    def test_download(self):
        with TemporaryDirectory() as folder:
            dest = Path(folder)
            for name in ("app.py", "engine.py", "reviewer.py", "panel.js", "panel.css",
                         "panel.html", "PILOT.md", "sources.json"):
                shutil.copyfile(ROOT/name, dest/name)
            shutil.copytree(ROOT/"internal", dest/"internal")
            subprocess.run([sys.executable, "-B", "app.py", "--build"], cwd=dest,
                           timeout=30, check=True, stdout=subprocess.DEVNULL)
            with ZipFile(dest/"SMARTon-pilot.zip") as archive:
                manifest = json.loads(archive.read("SMARTon-pilot/manifest.json"))
                for name, digest in manifest.items():
                    self.assertEqual(sha256(archive.read("SMARTon-pilot/" + name)).hexdigest(), digest)
                self.assertIn(b"connect-src 'none'", archive.read("SMARTon-pilot/SMARTon.html"))
                self.assertEqual(set(json.loads(archive.read("SMARTon-pilot/decisions.json"))),
                                 set(engine.CASES))

    def test_t26_continue(self):
        sha = head()
        result = subprocess.run([sys.executable, "-B", "app.py", "--continue"],
                                cwd=ROOT, capture_output=True, timeout=15)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        run = json.loads(result.stdout)
        self.assertEqual(run["allowed"], ["preliminary_docs"])
        self.assertEqual(run["attempts"], [])
        check_evidence({role: dict(row, sha=sha) for role, row in run["roles"].items()}, sha)
        evidence("T26", {"sha": sha, "exit": result.returncode, "stderr_bytes": len(result.stderr),
                          "stdout_sha256": sha256(result.stdout).hexdigest(),
                          "stdout": result.stdout.decode()})

    def test_t18_t34_boundaries(self):
        sha = head()
        clock = 100
        api = SnapshotAPI(lambda: clock)
        user = Principal("Lale", "Okur", True)
        observer = Principal("Çam", "Gözlemci", True)
        grant = Grant(frozenset({"snapshot:read"}), True, 300)
        key = ("Lale", "Okur", "metrics")
        for actor, total in ((user, 12), (observer, 37)):
            api.memberships[actor.tenant, actor.subject] = Membership("viewer", True)
            api.grants[actor.tenant, actor.subject, "metrics"] = grant
            api.sources[actor.tenant, "metrics"] = "verified"
            api.publish(Snapshot(actor.tenant, "özet", 1, "metrics", 200, total))
        api.publish(Snapshot("Çam", "özet", 2, "metrics", 300, 42))
        first = Snapshot("Lale", "price-cents", 1, "metrics", 200, 450)
        second = replace(first, version=2, valid_until=300, total=500)
        api.publish(first)
        api.publish(second)
        summary = "/v1/snapshots/özet/versions/"
        price = "/v1/snapshots/price-cents/versions/"
        requests, inventory, stops = [], [], []
        original_dispatch = MockMetrics.dispatch
        original_metrics, original_handle = engine.read_metrics, api.handle

        def observe(name, principal=user, path=summary+"1", method="GET", expected=first, **fields):
            timeline, attempts, responses = [], [], []

            def capture(*args, **kwargs):
                response = original_handle(*args, **kwargs)
                responses.append(response)
                return response

            def dispatch(adapter, *args, **kwargs):
                initial = counts.copy()
                index = len(timeline)
                result = original_dispatch(adapter, *args, **kwargs)
                start, end = timeline[index], timeline[-1]
                attempts.append([adapter.source, counts["dispatch"] - initial["dispatch"],
                                 counts["read"] - initial["read"], start["clock"], end["clock"],
                                 result["status"], result.get("reason"), 0])
                return result

            class ObservedRows(list):
                def append(self, row):
                    super().append(row)
                    if row["key"] != attempts[-1][0]:
                        raise AssertionError("Row did not follow its own dispatch")
                    attempts[-1][-1] += 1
                    timeline.append(["row", row["key"]])

            def metrics(case):
                timeline.append(["read_metrics", None])
                return original_metrics(case, row_factory=ObservedRows)

            with (measure_entries(events=timeline) as counts, patch.object(api, "handle", capture),
                  patch.object(engine, "read_metrics", metrics),
                  patch.object(MockMetrics, "dispatch", dispatch)):
                result = engine.preview_snapshot("organic", api, principal, method, path,
                                                 expected, **fields)
            self.assertEqual(len(responses), 1)
            response = responses[0]
            self.assertEqual(response.headers, {"Cache-Control": "no-store"})
            events = []
            for item in timeline:
                if isinstance(item, list):
                    events.append(item)
                elif item["method"] == "dispatch" and item["phase"] == "enter":
                    events.append(["dispatch", item["source"]])
                elif item["method"] == "read" and item["phase"] == "return" and item["status"] == "OK":
                    events.append(["nested_read" if item["depth"] else "direct_read", item["source"]])
            observation = [events.count(["read_metrics", None]), counts, attempts]
            if response.status != 200:
                self.assertEqual(result["decisions"], {"access": "DENY"})
                self.assertEqual(result["status"], "BLOCKED")
                stops.append([name, result["decisions"]])
            else:
                self.assertEqual(result["status"], "DRY_RUN_READY")
            requests.append([name, sha, response.status, path, clock, response.body,
                             result["decisions"]["access"], observation, events])

        for clock in (199, 200, 201):
            observe(f"price_{clock}", path=price+"1")
        observe("tenant_override", tenant="Çam")
        observe("role_override", role="viewer")
        observe("query_override", path=summary+"1?tenant=Çam")
        observe("post", method="POST")
        observe("no_context", None)
        observe("missing_mfa", replace(user, mfa=False))
        observe("foreign_membership", replace(user, tenant="Çam"))
        for name, member in (("guest", Membership("guest", True)), ("inactive", Membership("viewer", False))):
            api.memberships["Lale", name] = member
            api.grants["Lale", name, "metrics"] = grant
            observe(name, replace(user, subject=name))
        del api.grants[key]
        api.grants["Çam", "Okur", "metrics"] = grant
        api.grants["Lale", "Okur", "other"] = grant
        observe("borrowed_grant")
        api.grants[key] = replace(grant, active=False)
        observe("revoked_permission")
        api.grants[key] = replace(grant, scopes=grant.scopes | {"write"})
        observe("excess_scope")
        api.grants[key] = grant
        for name, version in (("foreign_version", 2), ("absent_version", 3)):
            path = summary + str(version)
            other = api.handle(observer, "GET", path)
            inventory.append([name, sha, clock, version, ("Lale", "özet", version) in api._versions,
                              ("Çam", "özet", version) in api._versions, other.status,
                              other.body if other.status == 200 else None])
            observe(name, path=path)
        observe("valid_again", path=price+"2", expected=second)
        data = normalize(map(json.dumps, requests), sha, "dispatch")
        check_isolation(data["records"], sha, inventory)
        check_delivery(data["records"], sha, data["counters"], data["rows"], route="dispatch",
                       channels=list(engine.SAMPLES), observations=data["observations"])
        self.assertEqual(len(stops), 16)
        # GitHub truncates a single annotation at 4096 characters. Preserve order
        # and bind every part to the same complete serialisation.
        record = dict(requests=requests, inventory=inventory, stopped=stops)
        digest = sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        for i in range(2):
            evidence(f"T18-T34-{i+1}", dict(sha=sha, digest=digest, offset=i*9,
                                           requests=requests[i*9:(i+1)*9]))
        evidence("T18-T34-setup", dict(sha=sha, digest=digest, inventory=inventory, stopped=stops))
