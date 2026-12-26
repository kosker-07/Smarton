"""Closed source-only product composition.

Existing MetadataAllocationRepository is disposable-profile only and MUST NOT
be reused for a normal product. Until an independently reviewed canonical
product evidence reader and transactional owner/reviewer receipt operation
exist, this call makes no connection or authority/binding allocation.
"""
from internal.runtime.current115_metadata_application_repository import MetadataAllocationResult

class ProductMetadataRepository:
    def __init__(self,*,enabled=False):
        if type(enabled) is not bool:
            raise ValueError("product metadata unavailable")
        self._enabled=enabled

    def prepare(self):
        """No client context/identity/approval arguments; no generic fallback."""
        if not self._enabled:
            return MetadataAllocationResult("HOLD_DISABLED")
        # Explicit unavailable rather than simulating authorization or passing
        # fixture approval to legacy allocator. No configurable bypass hook.
        return MetadataAllocationResult("HOLD_PRODUCT_AUTHORITY_NOT_REVIEWED")
