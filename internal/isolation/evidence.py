"""W06 synthetic checks only. Never install packages or release output."""

from hashlib import sha256
from html import unescape
import json
import math
import re

from .policy import ci_fixture_violations, violations


def scan_fixture(output):
    """Return a policy output_scan status for a synthetic UTF-8 artifact."""
    if type(output) is not bytes:
        return 'error'
    try:
        text = output.decode('utf-8')
    except UnicodeDecodeError:
        return 'error'
    if not text.strip() or '\x00' in text:
        return 'error'
    return 'flagged' if 'd11-fixture-marker' in text.casefold() else 'clean'


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate key')
    return obj


def check_isolation_fixture_json(raw, *, output, routing_verified, cleanup_verified, active_heavy):
    """Check a raw job proposal against separately observed pool state and plain text."""
    try:
        job = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object) if type(raw) is bytes else None
    except (ValueError, RecursionError):
        job = None
    if type(job) is not dict or 'output_scan' in job:
        job = None  # Reject self-reported scans while preserving pool violations.
    else:
        job['output_scan'] = scan_fixture(output)
    return violations(job, routing_verified=routing_verified, cleanup_verified=cleanup_verified,
                      active_heavy=active_heavy)


def check_ci_fixture_json(raw, *, expected_head):
    """Read original UTF-8 bytes so repeated groups or counts cannot disappear."""
    if type(raw) is not bytes:
        return ('encoding',)
    try:
        results = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return ('json',)
    return ci_fixture_violations(results, expected_head=expected_head)


def _scan_decoded(value, statuses):
    """Check JSON strings before serialization can re-escape control characters."""
    if isinstance(value, dict):
        for key, item in value.items():
            _scan_decoded(key, statuses)
            _scan_decoded(item, statuses)
    elif isinstance(value, list):
        for item in value:
            _scan_decoded(item, statuses)
    elif isinstance(value, str) and value.strip():
        statuses.add(scan_fixture(value.encode('utf-8')))
    elif isinstance(value, float) and not math.isfinite(value):
        statuses.add('error')


def scan_pinned_pilot_fixture(files, *, expected_sha256):
    """Require independent pins and a manifest binding all three handoff members."""
    if type(files) is not dict or type(expected_sha256) is not dict:
        return 'error'
    files = files.copy()
    if files.keys() != expected_sha256.keys() or 'manifest.json' not in files:
        return 'error'
    for name, content in files.items():
        pin = expected_sha256[name]
        if type(content) is not bytes or type(pin) is not str or sha256(content).hexdigest() != pin:
            return 'error'
    return _scan_bundle(files, expected_sha256['manifest.json'], member_pins=expected_sha256)


def scan_pilot_fixture(files, *, manifest_sha256):
    """Check synthetic handoff bytes against a separately supplied manifest pin.

    The pin identifies the manifest only. This checks raw and decoded JSON/HTML markers, not
    manifest semantics or the provenance of the other three files.
    """
    return _scan_bundle(files, manifest_sha256)


def _scan_bundle(files, manifest_sha256, *, member_pins=None):
    required = {'sources.json', 'manifest.json', 'decisions.json', 'SMARTon.html'}
    if type(files) is not dict or files.keys() != required:
        return 'error'
    statuses = {scan_fixture(content) for content in files.values()}
    if 'error' in statuses or type(manifest_sha256) is not str:
        return 'error'
    if sha256(files['manifest.json']).hexdigest() != manifest_sha256:
        return 'error'
    try:
        panel = unescape(files['SMARTon.html'].decode('utf-8'))
    except ValueError:
        return 'error'
    statuses.add(scan_fixture(panel.encode('utf-8')))
    if 'error' in statuses:
        return 'error'
    for name in required - {'SMARTon.html'}:
        try:
            value = json.loads(files[name].decode('utf-8'), object_pairs_hook=_unique_object)
            if member_pins is not None:
                if not isinstance(value, (dict, list)) or not value:
                    return 'error'
                if name == 'manifest.json' and (not isinstance(value, dict) or any(
                        value.get(key) != member_pins[key] for key in required - {name})):
                    return 'error'
            _scan_decoded(value, statuses)
            if 'error' in statuses:
                return 'error'
        except (ValueError, RecursionError):
            return 'error'
    return 'flagged' if 'flagged' in statuses else 'clean'


def sbom_violations(artifacts, *, reviewed, audit=None):
    """Compare the complete flat synthetic inventory, including nested packages.

    artifacts: name -> (version, bytes). Independently supplied reviewed map:
    name -> (exact version, SHA-256 hex, synthetic review role). Never trust
    package-provided review claims. Optional audit list receives only validated
    review pins and per-package rules, never artifact bytes or supplied versions.
    """
    if type(reviewed) is not dict or not reviewed or type(artifacts) is not dict:
        return ('inventory',)
    errors = set()
    projects = set()
    for name, pin in reviewed.items():
        if (type(name) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', name)
                or type(pin) is not tuple
                or len(pin) != 3 or any(type(v) is not str for v in pin)):
            return ('review',)
        # Python project aliases cannot carry separate pins in one environment.
        # Keep exact spelling mandatory when comparing the actual inventory.
        project = re.sub(r'[-_.]+', '-', name.lower())
        if project in projects or project.endswith('-'):
            return ('review',)
        projects.add(project)
        version, digest, role = pin
        if (not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version)
                or not re.fullmatch('[0-9a-f]{64}', digest) or role != 'mock-reviewer'):
            return ('review',)
    # Keep the inventory denial in the audit even if every known pin matches.
    # Never copy an unexpected package name or its metadata into evidence.
    if artifacts.keys() - reviewed.keys():
        errors.add('inventory')
        if audit is not None:
            audit.append((None, None, None, None, ('unexpected',)))
    for name, (version, digest, role) in reviewed.items():
        if name not in artifacts:
            errors.add('inventory')
            if audit is not None:
                audit.append((name, version, digest, role, ('missing',)))
            continue
        item = artifacts[name]
        rules = []
        if (type(item) is not tuple or len(item) != 2 or type(item[0]) is not str
                or type(item[1]) is not bytes or not item[1]):
            rules.append('artifact')
        else:
            if item[0] != version:
                rules.append('version')
            if sha256(item[1]).hexdigest() != digest:
                rules.append('digest')
        errors.update(rules)
        if audit is not None:
            audit.append((name, version, digest, role, tuple(sorted(rules))))
    return tuple(sorted(errors))
