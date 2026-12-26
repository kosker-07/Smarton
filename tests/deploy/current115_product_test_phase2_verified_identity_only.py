"""Exact VerifiedIdentity-only synthetic reviewer image projection.

No PostgreSQL adapter, request or role material. AST equivalence to the
canonical class is checked in focused source tests; no product source change.
"""
from dataclasses import dataclass

@dataclass(frozen=True, slots=True, repr=False)
class VerifiedIdentity:
    """Construct ONLY from trusted verified server-side authentication.

    Not a request DTO, and not proof by itself; caller owns IdP validation.
    """
    tenant: str
    subject: str
    mfa: bool

    def __post_init__(self):
        if type(self.mfa) is not bool or not all(type(v) is str and v.strip() and "\x00" not in v
                                                for v in (self.tenant, self.subject)):
            raise ValueError("invalid identity")

