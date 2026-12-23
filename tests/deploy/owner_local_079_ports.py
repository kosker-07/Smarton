"""Read-only fixed-port CI preflight; never signals or changes any listener."""
from __future__ import annotations

import os
import subprocess
from collections.abc import Callable

# Exactly the already reviewed owner loopback ports, not configurable fallback.
PORTS = (443, 8444)


def port_counts(output: str, port: int) -> tuple[int, int]:
    """Return listener count and exact standard-loopback count, without addresses."""
    if port not in PORTS:
        raise ValueError("unapproved port")
    rows = [line.split() for line in output.splitlines() if line.strip()]
    loopback = 0
    standard = {f"127.0.0.1:{port}", f"[::1]:{port}"}
    for row in rows:
        # ss -H -ltn shows LISTEN Recv-Q Send-Q LocalAddress:Port PeerAddress:Port.
        # Fail closed on malformed rows or a filter that reports another port.
        if (
            len(row) != 5
            or row[0] != "LISTEN"
            or not all(n.isascii() and n.isdecimal() for n in row[1:3])
            or ":" not in row[3]
            or row[3].rsplit(":", 1)[1] != str(port)
        ):
            raise ValueError("unexpected listener inventory")
        loopback += row[3] in standard
    return len(rows), loopback


def read_port(port: int, run: Callable = subprocess.run) -> tuple[int, int]:
    if port not in PORTS:
        raise ValueError("unapproved port")
    result = run(
        ["ss", "-H", "-ltn", f"sport = :{port}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    # A warning can mean an incomplete inventory. Treat it as HOLD, never free.
    if result.stderr:
        raise ValueError("listener inventory warning")
    return port_counts(result.stdout, port)


def required_ports(env: dict[str, str]) -> tuple[int, ...]:
    if (
        env.get("SMARTON_075_CI_DISPOSABLE") != "yes"
        or env.get("SMARTON_076_CI_DISPOSABLE") != "yes"
    ):
        raise ValueError("not an explicit disposable CI fixture")
    private = env.get("SMARTON_078_CI_DISPOSABLE", "no")
    if private not in ("yes", "no"):
        raise ValueError("invalid fixture mode")
    return PORTS if private == "yes" else PORTS[:1]


def check(env: dict[str, str], read: Callable = read_port, emit: Callable = print) -> int:
    try:
        ports = required_ports(env)
        counts = [(port, *read(port)) for port in ports]
    except (ValueError, OSError, subprocess.SubprocessError):
        # Do not print raw address inventory, process details, or exception text.
        emit("CI loopback HOLD: required port inventory failed; no listener changed")
        return 2
    for port, total, loopback in counts:
        emit(f"CI port {port}: listener_count={total}; standard_loopback_count={loopback}")
    if any(total for _, total, _ in counts):
        emit("CI loopback HOLD: required port occupied; no listener changed")
        return 2
    emit("CI loopback preflight PASS at snapshot; does not reserve ports")
    return 0


if __name__ == "__main__":
    raise SystemExit(check(dict(os.environ)))
