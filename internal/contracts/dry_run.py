"""Validate one synthetic status summary. Never authorizes an action."""

import json
from pathlib import Path


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


_V1 = json.loads(Path(__file__).with_name("dry_run_v1.json").read_text(encoding="utf-8"),
                 object_pairs_hook=_unique_object)


def status(raw: str) -> str:
    """Return DRY_RUN_READY or BLOCKED; incompatible JSON raises ValueError."""
    message = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(message, dict) or message.keys() != {"version", "simulation", "decisions"}:
        raise ValueError("invalid envelope")
    if (type(message["version"]) is not int or message["version"] != _V1["version"]
            or message["simulation"] is not True):
        raise ValueError("expected synthetic v1")

    decisions = message["decisions"]
    if not isinstance(decisions, dict):
        raise ValueError("expected decisions object")
    for gate in _V1["gates"]:
        value = decisions.pop(gate["name"], None)
        if value in gate["stop"]:
            if decisions:
                raise ValueError("unexpected decisions after stop")
            return "BLOCKED"
        if value != gate["continue"]:
            raise ValueError("missing or incompatible decision")
    if decisions:
        raise ValueError("unknown decision")
    return "DRY_RUN_READY"
