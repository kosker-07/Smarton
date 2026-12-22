"""Fail-closed pre-upload gate for reviewed text artifacts (W06/T23).

The caller supplies an independently approved, exact manifest and passes only
the returned bytes to its uploader. No network, environment/credential reads,
or artifact publication occurs here. This is defense in depth: a clean scan is
not proof of absence of all secrets, customer data, or publication approval.
"""
from dataclasses import dataclass
from hashlib import sha256
from html import unescape
import json
import os
from pathlib import Path
import re
import stat

_MAX_FILES = 32
_MAX_BYTES = 2 * 1024 * 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.(?:json|html|txt|md)")
_HEX = re.compile(r"[0-9a-f]{64}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b"
    r"|\b(?:authorization\s*[:=]\s*)?bearer\s+[A-Za-z0-9._~+/=-]{12,}"
    r"|\b(?:password|client_secret|api_key|access_token|refresh_token)\s*[:=]\s*[\"']?[^\s\"'<>,;]{4,}",
    re.I,
)
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "clientsecret", "apikey", "accesstoken",
    "refreshtoken", "authorization", "privatekey", "credential",
})
class GateRejected(Exception):
    """Only fixed reason codes reach logs; never file names or artifact contents."""

@dataclass(frozen=True)
class ApprovedArtifact:
    name: str
    content: bytes
    digest: str

def _reject(reason):
    raise GateRejected(reason)

def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        _reject("duplicate_json_key")
    return result

def _scan_text(value):
    # Decode HTML entities before inspecting; bounded expansion fails closed.
    for _ in range(4):
        if _CONTROL.search(value) or _CREDENTIAL.search(value):
            _reject("credential_or_control")
        decoded = unescape(value)
        if decoded == value:
            return value
        value = decoded
    _reject("encoded_depth")

def _scan_json(value, depth=0):
    if depth > 32:
        _reject("json_depth")
    if isinstance(value, dict):
        for key, item in value.items():
            decoded_key = _scan_text(key)
            if re.sub(r"[^a-z0-9]", "", decoded_key.lower()) in _SENSITIVE_KEYS:
                _reject("credential_field")
            _scan_json(item, depth+1)
    elif isinstance(value, list):
        for item in value:
            _scan_json(item, depth+1)
    elif isinstance(value, str):
        _scan_text(value)

def _read(directory_fd, name, pin):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                _reject("not_regular")
            data = f.read(_MAX_BYTES + 1)
    except OSError:
        _reject("unreadable")
    if len(data) > _MAX_BYTES or not data.strip():
        _reject("size")
    if sha256(data).hexdigest() != pin:
        _reject("digest")
    try:
        decoded = data.decode("utf-8", errors="strict")
        _scan_text(decoded)
        if name.endswith(".json"):
            obj = json.loads(decoded, object_pairs_hook=_unique,
                             parse_constant=lambda _: _reject("invalid_json"))
            if not isinstance(obj, (dict, list)):
                _reject("invalid_json")
            _scan_json(obj)
    except (UnicodeError, ValueError, RecursionError):
        _reject("invalid_text")
    return ApprovedArtifact(name, data, pin)

def approve_artifacts(directory, *, expected_sha256):
    """Return immutable verified bytes, not paths to re-open after scanning.

    Dedicated staging directory and trusted pins are mandatory. Extra,
    missing, binary, linked, malformed, oversized or suspicious output blocks
    the entire batch. Caller must still enforce rights, scope, exact approval,
    and independently trusted manifest provenance.
    """
    if (type(expected_sha256) is not dict or
            not 1 <= len(expected_sha256) <= _MAX_FILES):
        _reject("manifest")
    pins = expected_sha256.copy()
    if any(type(name) is not str or not _NAME.fullmatch(name)
           or type(digest) is not str or not _HEX.fullmatch(digest)
           for name, digest in pins.items()):
        _reject("manifest")
    try:
        directory = Path(directory)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, TypeError):
        _reject("directory")
    try:
        if set(os.listdir(fd)) != pins.keys():
            _reject("inventory")
        artifacts = tuple(_read(fd, name, pins[name]) for name in sorted(pins))
        if set(os.listdir(fd)) != pins.keys():
            _reject("inventory")
        return artifacts
    except OSError:
        _reject("directory")
    finally:
        os.close(fd)
