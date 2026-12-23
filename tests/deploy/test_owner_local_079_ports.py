"""Offline strict fixture gate tests; no actual port or network changes."""
from __future__ import annotations

import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, call

spec = importlib.util.spec_from_file_location(
    "owner_local_079_ports", Path(__file__).with_name("owner_local_079_ports.py")
)
assert spec is not None and spec.loader is not None
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

LEGACY = {"SMARTON_075_CI_DISPOSABLE": "yes", "SMARTON_076_CI_DISPOSABLE": "yes"}
PRIVATE = dict(LEGACY, SMARTON_078_CI_DISPOSABLE="yes")


class PortGate(unittest.TestCase):
    def evaluate(self, env=PRIVATE, read=None):
        if read is None:
            read = Mock(return_value=(0, 0))
        lines: list[str] = []
        status = gate.check(env, read=read, emit=lines.append)
        return status, read, "\n".join(lines)

    def test_private_both_free_snapshot(self):
        status, read, text = self.evaluate()
        self.assertEqual(status, 0)
        self.assertEqual(read.call_args_list, [call(443), call(8444)])
        self.assertIn("does not reserve", text)

    def test_legacy_only_443(self):
        status, read, text = self.evaluate(LEGACY)
        self.assertEqual(status, 0)
        read.assert_called_once_with(443)
        self.assertNotIn("8444", text)

    def test_8444_occupied_precise_no_raw_address(self):
        status, _, text = self.evaluate(read=Mock(side_effect=[(0, 0), (1, 0)]))
        self.assertEqual(status, 2)
        self.assertIn("port 443: listener_count=0", text)
        self.assertIn("port 8444: listener_count=1", text)
        self.assertIn("HOLD", text)
        self.assertIn("no listener changed", text)

    def test_443_occupied_private(self):
        status, _, text = self.evaluate(read=Mock(side_effect=[(1, 0), (0, 0)]))
        self.assertEqual(status, 2)
        self.assertIn("port 443: listener_count=1", text)
        self.assertIn("port 8444: listener_count=0", text)

    def test_existing_loopback_also_occupied(self):
        status, _, text = self.evaluate(read=Mock(side_effect=[(1, 1), (1, 1)]))
        self.assertEqual(status, 2)
        self.assertIn("standard_loopback_count=1", text)

    def test_missing_disposable_guard_does_not_scan(self):
        for env in ({}, {"SMARTON_075_CI_DISPOSABLE":"yes"}, {"SMARTON_076_CI_DISPOSABLE":"yes"}):
            with self.subTest(env=env):
                status, read, text = self.evaluate(env)
                self.assertEqual(status, 2)
                read.assert_not_called()
                self.assertIn("HOLD", text)

    def test_invalid_private_guard_does_not_scan(self):
        status, read, _ = self.evaluate(dict(LEGACY,SMARTON_078_CI_DISPOSABLE="false"))
        self.assertEqual(status, 2)
        read.assert_not_called()

    def test_missing_ss_or_timeout_fail_closed(self):
        for exc in (
            FileNotFoundError("internal path"),
            subprocess.TimeoutExpired(["ss"],5,stderr="secret metadata"),
            subprocess.CalledProcessError(1,["ss"],stderr="secret metadata"),
            ValueError("malformed raw address"),
        ):
            with self.subTest(exc=type(exc).__name__):
                status, _, text = self.evaluate(read=Mock(side_effect=exc))
                self.assertEqual(status, 2)
                self.assertNotIn("metadata", text)
                self.assertNotIn("raw address", text)
                self.assertNotIn("internal path", text)

    def test_parser_handles_standard_loopbacks(self):
        rows = "LISTEN 0 16 127.0.0.1:443 0.0.0.0:*\nLISTEN 0 32 [::1]:443 [::]:*"
        self.assertEqual(gate.port_counts(rows,443),(2,2))

    def test_parser_handles_nonstandard_and_wildcards(self):
        rows = "LISTEN 0 16 0.0.0.0:8444 0.0.0.0:*\nLISTEN 0 16 *:8444 *:*\nLISTEN 0 8 [::]:8444 [::]:*"
        self.assertEqual(gate.port_counts(rows,8444),(3,0))

    def test_parser_rejects_wrong_port_and_malformed_rows(self):
        for row in (
            "LISTEN 0 1 0.0.0.0:8080 0.0.0.0:*",
            "ESTAB 0 1 0.0.0.0:443 0.0.0.0:*",
            "LISTEN 0 1 443 0.0.0.0:*",
            "LISTEN 0 x *:443 *:*",
            "LISTEN 0 1 *:443",
            "State Recv-Q Send-Q LocalAddress PeerAddress",
            "LISTEN 0 1 *:443 *:* extra",
        ):
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    gate.port_counts(row,443)

    def test_exact_subprocess_readonly_arguments(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["ss"],0,stdout="LISTEN 0 1 *:8444 *:*\n",stderr=""
        ))
        self.assertEqual(gate.read_port(8444,run=run),(1,0))
        run.assert_called_once_with(
            ["ss","-H","-ltn","sport = :8444"],
            check=True,capture_output=True,text=True,timeout=5
        )

    def test_warning_with_empty_stdout_not_free(self):
        run=Mock(return_value=subprocess.CompletedProcess(["ss"],0,stdout="",stderr="warning"))
        with self.assertRaises(ValueError):
            gate.read_port(443,run=run)

    def test_unapproved_port_denied_before_subprocess(self):
        run=Mock()
        with self.assertRaises(ValueError):
            gate.read_port(4430,run=run)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
