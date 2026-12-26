"""Normal product OIDC reviewer cryptographic composition — closed runtime.

No actual product issuer or durable purpose-specific state/code/PKCE/nonce
adapter is approved. The pure cryptographic observation below reuses the
existing exact verifier and policy contract; it cannot return a usable
VerifiedIdentity, reviewer decision, receipt, session, or authority.
Synthetic tests supply generated keys and disposable nonce state only.
"""
from dataclasses import dataclass
import time
from internal.auth.oidc_identity import OIDCIdentityVerifier
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_metadata_identity_receipt import (
    AUDIENCE,APPROVED_PRODUCT_ISSUER,APPROVED_PRODUCT_POLICY_SHA,ProductReviewerPolicy,
    inspect_product_reviewer_policy,
)
DECISION_STEP_UP="DECISION_STEP_UP"

@dataclass(frozen=True,slots=True,repr=False)
class ProductReviewerCryptographicObservation:
    signature_and_policy_valid:bool
    state:str="HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED"
    execution_authorized:bool=False
    receipt_verified:bool=False

def observe_product_reviewer_cryptography(*,policy,issuer,expected_issuer,keys,bindings,binding,mfa_acr,
                                         token,expected_nonce,purpose,redeem_nonce,clock=time.time):
    """Contract-only cryptographic observation, never operational authority.

    An actual product callback must independently validate server state,
    code/PKCE, protected issuer/config and durable, purpose-bound nonce.
    The supplied redeemer here is a test/development observation boundary;
    it is not a product authorization adapter or a persisted receipt.
    Policy recomputed exactly before any nonce redemption.
    """
    try:
        if type(policy) is not ProductReviewerPolicy or policy.execution_authorized is not False or purpose!=DECISION_STEP_UP or not callable(redeem_nonce):
            return ProductReviewerCryptographicObservation(False)
        rebuilt=inspect_product_reviewer_policy(issuer=issuer,expected_issuer=expected_issuer,audience=AUDIENCE,
            keys=keys,bindings=bindings,binding=binding,mfa_acr=mfa_acr)
        if rebuilt!=policy:return ProductReviewerCryptographicObservation(False)
        called=False
        def redeem(nonce):
            nonlocal called
            if called or nonce!=expected_nonce:return False
            called=True
            return redeem_nonce(DECISION_STEP_UP,nonce) is True
        verifier=OIDCIdentityVerifier(issuer=issuer,audience=AUDIENCE,keys=keys,bindings=bindings,mfa_acr=mfa_acr,
            redeem_nonce=redeem,clock=clock,max_auth_age=300,max_token_age=600)
        identity=verifier.verify(token,expected_nonce=expected_nonce)
        valid=(type(identity) is VerifiedIdentity and called and
               (identity.tenant,identity.subject,identity.mfa)==(binding.tenant,binding.reviewer_actor,True))
        # Never return an identity usable by an actual reviewer service.
        return ProductReviewerCryptographicObservation(valid)
    except Exception:
        return ProductReviewerCryptographicObservation(False)

class ProductReviewerIdentityVerifier:
    """Default-off actual product callback boundary; no operational adapter.

    No arbitrary issuer/actor/callback injection. Separate reviewed issuer
    pins and durable state/nonce operation are prerequisites, not toggles.
    """
    def __init__(self,*,enabled=False):
        if type(enabled) is not bool:raise ValueError("product reviewer unavailable")
        self._enabled=enabled
    def readiness(self):
        if not self._enabled:return "HOLD_DISABLED"
        if APPROVED_PRODUCT_ISSUER is None or APPROVED_PRODUCT_POLICY_SHA is None:
            return "HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED"
        return "HOLD_PRODUCT_DURABLE_AUTH_TRANSACTION_NOT_REVIEWED"
    def verify(self,*,token,expected_nonce,purpose):
        # No token parsing, logging, storage, callback or identity under
        # this closed actual composition. No generic verifier fallback.
        return None
