"""Redacted consent handoff shared by the consent operator and collector.

The digests do not grant collection. Current authenticated PostgreSQL
source/audit/append functions independently validate the signed-consent row.
"""
from dataclasses import dataclass

STATUS="VERIFIED_DELEGATION_EXECUTION_HOLD"

@dataclass(frozen=True,repr=False,slots=True)
class VerifiedConsentMetadata:
    action_sha256: bytes
    state_sha256: bytes
    token_sha256: bytes
    status: str = STATUS
    execution_authorized: bool = False
