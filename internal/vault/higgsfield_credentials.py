"""Separate Higgsfield credential envelope for SMARTon (server-side only).

Offline enrollment is deliberately separate from media execution. Never place
a real credential, key-encryption key, or file containing them in this repo.
A media budget and current independent generation authorization are separate
gates. No provider request or production migration is performed here.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from typing import Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_DOMAIN = "smarton-higgsfield-media-credential-v1"
_PROVIDER = "higgsfield"
_KEY_VERSION = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
# The official Authorization form separates key ID and secret with a colon.
# Reject ambiguous values, whitespace, controls, and header injection.
_KEY_PART = re.compile(r"[A-Za-z0-9_-]{1,512}", re.ASCII)
_MAX_FILE = 8192

class MediaCredentialUnavailable(ValueError):
    """A deliberately non-disclosing credential failure."""


def _fail():
    raise MediaCredentialUnavailable("media credential unavailable") from None


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _parse(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            _fail()
        return result
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_FILE:
        _fail()
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    except (ValueError, UnicodeError, TypeError):
        _fail()
    if type(value) is not dict:
        _fail()
    return value


def _scope_text(value):
    return (type(value) is str and 0 < len(value) <= 128 and
            value == value.strip() and all(ord(c) >= 32 and not 127 <= ord(c) <= 159
                                            for c in value))


@dataclass(frozen=True, slots=True, repr=False)
class MediaCredentialScope:
    tenant: str
    subject: str
    environment: str
    generation: int

    def __post_init__(self):
        if (not _scope_text(self.tenant) or not _scope_text(self.subject)
                or self.environment not in ("development", "production")
                or type(self.generation) is not int
                or not 1 <= self.generation <= 2**53 - 1):
            _fail()

    def metadata(self):
        return {"tenant": self.tenant, "subject": self.subject,
                "environment": self.environment, "generation": self.generation}

    def __repr__(self):
        return "MediaCredentialScope(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class HiggsfieldCredential:
    key_id: str
    secret: str

    def __post_init__(self):
        if (type(self.key_id) is not str or type(self.secret) is not str
                or _KEY_PART.fullmatch(self.key_id) is None
                or _KEY_PART.fullmatch(self.secret) is None):
            _fail()

    def authorization_header(self) -> str:
        """Only the independently authorized private backend may call this."""
        return "Key " + self.key_id + ":" + self.secret

    def __repr__(self):
        return "HiggsfieldCredential(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class MediaCredentialRecord:
    scope: MediaCredentialScope
    key_version: str
    nonce: bytes
    ciphertext: bytes

    def __post_init__(self):
        if (type(self.scope) is not MediaCredentialScope
                or type(self.key_version) is not str
                or _KEY_VERSION.fullmatch(self.key_version) is None
                or type(self.nonce) is not bytes or len(self.nonce) != 12
                or type(self.ciphertext) is not bytes
                or not 16 < len(self.ciphertext) <= 4096):
            _fail()

    def encode(self) -> bytes:
        return _canonical({"domain": _DOMAIN, "provider": _PROVIDER,
                           **self.scope.metadata(), "key_version": self.key_version,
                           "nonce": base64.b64encode(self.nonce).decode("ascii"),
                           "ciphertext": base64.b64encode(self.ciphertext).decode("ascii")})

    @classmethod
    def decode(cls, raw):
        d = _parse(raw)
        if set(d) != {"domain", "provider", "tenant", "subject", "environment",
                      "generation", "key_version", "nonce", "ciphertext"}:
            _fail()
        if d["provider"] != _PROVIDER or d["domain"] != _DOMAIN:
            _fail()
        try:
            b64 = lambda name: base64.b64decode(d[name], validate=True)
            scope = MediaCredentialScope(d["tenant"], d["subject"],
                                         d["environment"], d["generation"])
            record = cls(scope, d["key_version"], b64("nonce"), b64("ciphertext"))
        except (ValueError, TypeError, UnicodeError, KeyError):
            _fail()
        # Reject noncanonical representations and trailing bytes.
        if record.encode() != raw:
            _fail()
        return record

    def __repr__(self):
        return "MediaCredentialRecord(<redacted>)"


def _aad(scope, key_version):
    return _canonical({"domain": _DOMAIN, "provider": _PROVIDER,
                       **scope.metadata(), "key_version": key_version})


def _key(keyring, version):
    # The caller must supply a dedicated media KEK, not any OpenAI/LLM key.
    if not callable(keyring) or _KEY_VERSION.fullmatch(version) is None:
        _fail()
    try:
        key = keyring(version)
    except Exception:
        _fail()
    if type(key) is not bytes or len(key) != 32:
        _fail()
    return key


def seal_credential(scope: MediaCredentialScope, credential: HiggsfieldCredential,
                    *, key_version: str, media_keyring: Callable[[str], bytes]):
    """Encrypt offline; neither configuration nor funding is inferred."""
    if (type(scope) is not MediaCredentialScope or type(credential) is not HiggsfieldCredential
            or type(key_version) is not str):
        _fail()
    key = _key(media_keyring, key_version)
    nonce = os.urandom(12)
    clear = _canonical({"key_id": credential.key_id, "secret": credential.secret})
    cipher = AESGCM(key).encrypt(nonce, clear, _aad(scope, key_version))
    return MediaCredentialRecord(scope, key_version, nonce, cipher)


def open_credential(record: MediaCredentialRecord, *, expected: MediaCredentialScope,
                    media_keyring: Callable[[str], bytes], current_authority: Callable):
    """Open only via independently supplied current media authority.

    The authority function must be the server's real current-grant resolver,
    not request data or a user-provided boolean. This module cannot mint
    authorization, validate funds, or authorize a generation.
    """
    if type(record) is not MediaCredentialRecord or type(expected) is not MediaCredentialScope:
        _fail()
    if record.scope != expected or not callable(current_authority):
        _fail()
    try:
        if current_authority(expected) is not True:
            _fail()
        raw = AESGCM(_key(media_keyring, record.key_version)).decrypt(
            record.nonce, record.ciphertext, _aad(expected, record.key_version))
        data = _parse(raw)
        if set(data) != {"key_id", "secret"} or _canonical(data) != raw:
            _fail()
        return HiggsfieldCredential(data["key_id"], data["secret"])
    except Exception:
        _fail()


def read_root_credential_fd(fd: int) -> HiggsfieldCredential:
    """Offline root-only secret ingress, never an HTTP/browser or CLI argv."""
    if os.geteuid() != 0 or type(fd) is not int or fd < 3:
        _fail()
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or
                stat.S_IMODE(before.st_mode) not in (0o400, 0o600) or before.st_nlink != 1
                or not 0 < before.st_size <= _MAX_FILE):
            _fail()
        raw = os.pread(fd, _MAX_FILE + 1, 0)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size,
                                         after.st_mtime_ns, after.st_ctime_ns):
            _fail()
        data = _parse(raw)
        if set(data) != {"key_id", "secret"}:
            _fail()
        return HiggsfieldCredential(data["key_id"], data["secret"])
    except Exception:
        _fail()


class PrivateMediaCredentialStore:
    """Immutable ciphertext file store under an explicitly pre-opened root FD.

    No default directory, no live attach, no current-generation pointer or
    overwrite. The caller's approved media enrollment/rotation ledger must
    supply the exact scope and generation; absence is HOLD.
    """
    def __init__(self, directory_fd: int):
        if os.geteuid() != 0 or type(directory_fd) is not int or directory_fd < 3:
            _fail()
        try:
            info = os.fstat(directory_fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) != 0o700):
                _fail()
            self._fd = os.dup(directory_fd)
        except Exception:
            _fail()

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _name(self, scope):
        if self._fd is None or type(scope) is not MediaCredentialScope:
            _fail()
        return hashlib.sha256(_canonical({"domain": _DOMAIN, **scope.metadata()})).hexdigest() + ".enc"

    def enroll(self, record: MediaCredentialRecord):
        if type(record) is not MediaCredentialRecord:
            _fail()
        name = self._name(record.scope)
        fd = None
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=self._fd)
            raw = record.encode()
            with os.fdopen(fd, "wb", closefd=True) as stream:
                fd = None
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(self._fd)
        except Exception:
            # A failed write may leave a corrupt immutable record; it stays
            # unavailable and must be quarantined by the independent operator.
            if fd is not None:
                os.close(fd)
            _fail()

    def read_ciphertext(self, scope: MediaCredentialScope):
        name = self._name(scope)
        fd = None
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._fd)
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                    or not 0 < before.st_size <= _MAX_FILE):
                _fail()
            raw = os.pread(fd, _MAX_FILE + 1, 0)
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size,
                                         after.st_mtime_ns, after.st_ctime_ns):
                _fail()
            record = MediaCredentialRecord.decode(raw)
            if record.scope != scope:
                _fail()
            return record
        except Exception:
            _fail()
        finally:
            if fd is not None:
                os.close(fd)


def status_without_provider(record: MediaCredentialRecord | None, expected: MediaCredentialScope):
    """Redacted technical UI status only. Does not imply funded or usable."""
    configured = type(record) is MediaCredentialRecord and record.scope == expected
    return {"provider": _PROVIDER, "credentialStored": configured,
            "connectionStatus": "CREDENTIAL_STORED_NOT_VERIFIED" if configured else "NOT_CONFIGURED",
            "fundsVerified": False, "generationAuthorized": False}
