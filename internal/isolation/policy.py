"""Validate a proposed synthetic test environment. Never dispatch or reserve work."""

import re


def ci_fixture_violations(results, *, expected_head):
    """Check synthetic W06 summaries only; no CI provenance or acceptance implied."""
    if type(expected_head) is not str or not re.fullmatch('[0-9a-f]{40}', expected_head):
        return ('head',)
    required = ('T17', 'T23', 'T32')
    if type(results) is not dict or results.keys() != set(required):
        return ('coverage',)
    denied = []
    for test in required:
        row = results[test]
        if (type(row) is not dict or row.keys() != {'head', 'pass', 'fail', 'skip'}
                or row['head'] != expected_head
                or any(type(row[k]) is not int for k in ('pass', 'fail', 'skip'))
                or row['pass'] <= 0 or row['fail'] != 0 or row['skip'] != 0):
            denied.append(test)
    return tuple(denied)


_PROFILE = {
    "data": "synthetic",
    "provider": "gpt-mock",
    "network": "disabled",
    "workspace": "disposable",
    "services": "private-mocks",
    "storage": "private-ephemeral",
    "privileged": False,
    "host_mounts": False,
    "shared_cache": False,
    "inherit_environment": False,
    "credentials": False,
    "tools": False,
    "publish": False,
    "output_scan": "clean",
}


def violations(profile, *, routing_verified, cleanup_verified, active_heavy):
    """Return fixed rule names only. Pool observations come from outside the job.

    Model one more heavy job; an empty result means fixture conformance only.
    The scan status models independent evidence, not an actual content scan.
    """
    denied = []
    if routing_verified is not True:
        denied.append("routing")
    if cleanup_verified is not True:
        denied.append("cleanup")
    if type(active_heavy) is not int or not 0 <= active_heavy < 2:
        denied.append("capacity")
    if type(profile) is not dict or profile.keys() != _PROFILE.keys():
        denied.append("schema")
    else:
        for field, required in _PROFILE.items():
            value = profile[field]
            if type(value) is not type(required) or value != required:
                denied.append(field)
    return tuple(denied)
