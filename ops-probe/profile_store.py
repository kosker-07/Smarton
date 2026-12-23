"""Tenant-scoped versioned profile store (synthetic offline contract).

Kinds: product, brand, market, price, goal. Versions are immutable: new data
publishes a new version and old rows never change. Reads are tenant-scoped;
cross-tenant reads return an indistinguishable 404. The payload never stores
credentials or child PII; reserved keys are rejected at import.
"""

import re
from dataclasses import dataclass, field
from time import time

MAX_VERSION = 10**19 - 1
PROFILE_KINDS = frozenset({'product', 'brand', 'market', 'price', 'goal'})

# Reserved payload keys are never stored in this marketing profile store.
# Credentials and child PII stay out of scope by construction.
RESERVED_KEYS = frozenset({
    'password', 'passwd', 'secret', 'credential', 'token', 'api_key',
    'apikey', 'client_secret', 'private_key', 'refresh_token',
    'access_token', 'mfa_code', 'recovery_code',
    'child_id', 'child_name', 'child_dob', 'birthdate', 'date_of_birth',
    'parent_email', 'guardian_email',
})

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}')


@dataclass(frozen=True, slots=True)
class Profile:
    """One immutable profile version, validated before storage."""

    tenant: str
    kind: str
    version: int
    source_key: str
    payload: dict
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
        for key in self.payload:
            if type(key) is not str or key in RESERVED_KEYS:
                raise ValueError('reserved or invalid payload key')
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
    are never mutated or removed.
    """

    def __init__(self, clock=time):
        self._clock = clock
        self._profiles: dict[tuple[str, str, int], Profile] = {}
        self._by_source: dict[tuple[str, str, str], int] = {}
        self._next_version: dict[tuple[str, str], int] = {}

    def import_profile(self, tenant, subject, kind, source_key, payload, valid_until):
        """Import or deduplicate one profile version. Server-side only."""
        if not all(type(s) is str and s.strip() for s in (tenant, subject, kind)):
            return Response(400)
        if kind not in PROFILE_KINDS:
            return Response(400)
        try:
            row = Profile(
                tenant=tenant, kind=kind,
                version=self._next_version.get((tenant, kind), 1),
                source_key=source_key, payload=payload,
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
        return Response(201, {'version': version, 'source_key': source_key})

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
            'source_key': row.source_key, 'payload': dict(row.payload),
            'valid_until': row.valid_until,
        })
