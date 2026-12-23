"""Tenant-scoped versioned profile store (synthetic offline contract).

Kinds: product, brand, market, price, goal. Versions are immutable: new data
publishes a new version and old rows never change. Reads are tenant-scoped;
cross-tenant reads return an indistinguishable 404. The payload never stores
credentials or child PII; an allow-list of fields per kind is enforced instead
of a deny-list, recursively and case-insensitively. The stored payload is a
canonical deep copy with its SHA-256 digest so caller mutation cannot alter it.
"""

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from time import time

MAX_VERSION = 10**19 - 1
PROFILE_KINDS = frozenset({'product', 'brand', 'market', 'price', 'goal'})

# Allow-list of payload fields per kind. Anything not listed for the kind is
# rejected, recursively, case-insensitively. Credentials and child PII are out
# of scope because they are not in any allow-list.
PROFILE_ALLOW_LIST = {
    'product': frozenset({'title', 'description', 'price_cents', 'currency', 'age_min', 'age_max'}),
    'brand': frozenset({'name', 'slogan', 'logo_ref', 'primary_color'}),
    'market': frozenset({'region', 'language', 'segment', 'size'}),
    'price': frozenset({'price_cents', 'currency', 'denominator', 'interval'}),
    'goal': frozenset({'registrations', 'completions', 'subscribers', 'retention'}),
}

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}')


def _canonical_sha256(payload):
    """SHA-256 digest of canonical JSON for immutability evidence."""
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    ).hexdigest()


def _validate_payload_keys(kind, node, path='$'):
    """Reject any key not in the kind's allow-list, recursively, case-insensitively."""
    allowed = PROFILE_ALLOW_LIST[kind]
    if isinstance(node, dict):
        for key in node:
            if type(key) is not str:
                raise ValueError('invalid payload key at %s' % path)
            if key.lower() not in allowed:
                raise ValueError('field not allowed for kind %s: %s at %s' % (kind, key, path))
            _validate_payload_keys(kind, node[key], path + '.' + key)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _validate_payload_keys(kind, item, path + '[%d]' % index)


@dataclass(frozen=True, slots=True)
class Profile:
    """One immutable profile version, validated before storage."""

    tenant: str
    kind: str
    version: int
    source_key: str
    payload: dict
    payload_sha256: str
    valid_until: int  # UTC epoch seconds
    updated_at: int  # UTC epoch seconds
    active: bool = True

    def __post_init__(self):
        if not all(type(s) is str and s.strip() for s in (self.tenant, self.kind, self.source_key)):
            raise ValueError('missing profile key')
        if self.kind not in PROFILE_KINDS:
            raise ValueError('unknown profile kind')
        if not _NAME.fullmatch(self.source_key):
            raise ValueError('invalid source key')
        if not isinstance(self.payload, dict):
            raise ValueError('payload must be an object')
        _validate_payload_keys(self.kind, self.payload)
        if type(self.payload_sha256) is not str or not self.payload_sha256:
            raise ValueError('missing payload digest')
        if not all(type(n) is int for n in (self.version, self.valid_until, self.updated_at)):
            raise ValueError('expected integer fields')
        if not 1 <= self.version <= MAX_VERSION:
            raise ValueError('invalid profile version')


@dataclass
class Response:
    status: int
    body: dict = field(default_factory=dict)
    headers: dict = field(default_factory=lambda: {'Cache-Control': 'no-store'})


class ProfileAPI:
    """In-memory synthetic store mirroring the PostgreSQL profile_v1 contract.

    Imports are deduplicated by (tenant, kind, source_key): re-importing an
    approved source key returns the existing latest version instead of
    publishing a duplicate. New data publishes a new version; old versions
    are never mutated or removed. Versions are server-assigned.
    """

    def __init__(self, clock=time):
        self._clock = clock
        self._profiles: dict[tuple[str, str, int], Profile] = {}
        self._by_source: dict[tuple[str, str, str], int] = {}
        self._next_version: dict[tuple[str, str], int] = {}
        self._revoked: list[dict] = []

    def import_profile(self, tenant, subject, kind, source_key, payload, valid_until):
        """Import or deduplicate one profile version. Server-side only."""
        if not all(type(s) is str and s.strip() for s in (tenant, subject, kind)):
            return Response(400)
        if kind not in PROFILE_KINDS:
            return Response(400)
        if type(source_key) is not str or not _NAME.fullmatch(source_key):
            return Response(400)
        try:
            stored_payload = copy.deepcopy(payload)
            _validate_payload_keys(kind, stored_payload)
            row = Profile(
                tenant=tenant, kind=kind,
                version=self._next_version.get((tenant, kind), 1),
                source_key=source_key, payload=stored_payload,
                payload_sha256=_canonical_sha256(stored_payload),
                valid_until=valid_until, updated_at=int(self._clock()),
            )
        except ValueError:
            return Response(400)
        source_index = (tenant, kind, source_key)
        if source_index in self._by_source:
            # Deduplicate by approved source key: no duplicate version.
            existing = self._profiles[(tenant, kind, self._by_source[source_index])]
            return Response(200, {'deduplicated': True, 'version': existing.version,
                                  'source_key': existing.source_key})
        version = row.version
        key = (tenant, kind, version)
        if key in self._profiles:
            return Response(409, {'status': 'UNKNOWN'})
        self._profiles[key] = row
        self._by_source[source_index] = version
        self._next_version[(tenant, kind)] = version + 1
        return Response(201, {'version': version, 'source_key': source_key,
                              'payload_sha256': row.payload_sha256})

    def revoke_profile(self, tenant, subject, kind, source_key):
        """Audited revoke: mark the latest version of a source inactive."""
        if not all(type(s) is str and s.strip() for s in (tenant, subject, kind)):
            return Response(400)
        if kind not in PROFILE_KINDS:
            return Response(400)
        source_index = (tenant, kind, source_key)
        version = self._by_source.get(source_index)
        if version is None:
            return Response(404)
        row = self._profiles.get((tenant, kind, version))
        if row is None or row.active is not True:
            return Response(404)
        revoked = Profile(
            tenant=row.tenant, kind=row.kind, version=row.version,
            source_key=row.source_key, payload=row.payload,
            payload_sha256=row.payload_sha256,
            valid_until=row.valid_until, updated_at=int(self._clock()),
            active=False,
        )
        self._profiles[(tenant, kind, version)] = revoked
        self._revoked.append({
            'tenant': tenant, 'kind': kind, 'source_key': source_key,
            'version': version, 'revoked_at': revoked.updated_at,
        })
        return Response(200, {'revoked': True, 'version': version,
                              'source_key': source_key})

    def read_profile(self, tenant, subject, kind, version):
        """Tenant-scoped read. Cross-tenant reads are indistinguishable 404s."""
        if not all(type(s) is str and s.strip() for s in (tenant, subject, kind)):
            return Response(401)
        if kind not in PROFILE_KINDS:
            return Response(404)
        if type(version) is not int or not 1 <= version <= MAX_VERSION:
            return Response(400)
        row = self._profiles.get((tenant, kind, version))
        if row is None:
            return Response(404)
        if row.active is not True:
            return Response(403)
        now = int(self._clock())
        if now >= row.valid_until:
            return Response(409, {'status': 'UNKNOWN'})
        return Response(200, {
            'tenant': row.tenant, 'kind': row.kind, 'version': row.version,
            'source_key': row.source_key, 'payload': copy.deepcopy(row.payload),
            'payload_sha256': row.payload_sha256,
            'valid_until': row.valid_until,
        })
