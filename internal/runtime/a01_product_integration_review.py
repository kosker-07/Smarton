"""A01 ordinary-worker integration contract, REVIEW ONLY / permanently closed.

The current worker insists on exact ordinary transport classes. A broker that
keeps credentials outside the worker cannot be substituted through duck typing.
This module proves compatibility with exact classes using permanently denied
callbacks, never hands a broker/credential to the worker, and specifies the
missing independent acceptance and cost boundaries. It is not a launch adapter.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from hashlib import sha256
from internal.skills.role_execution import TransportRequest
from internal.skills.deepseek_strategy_transport import (
    DeepSeekStrategyTransport,DeepSeekResponseEvidence,_payload,MODEL,RATE,
    INPUT_RATE,OUTPUT_RATE,CONTEXT_TOKENS,
)
from internal.skills.openai_transport import OpenAIResponsesTransport
from internal.skills.loader import _hex

def _deny(*args,**kwargs):return None

def closed_ordinary_transport(provider,model):
    """Exact existing builder-compatible class; no transport or gateway activation.
    Every callback denies even if an external caller constructs a new instance.
    Never pass gateway.resolve_credential_current into a worker callback.
    """
    if provider=="deepseek" and model==MODEL:
        return DeepSeekStrategyTransport(_deny,_deny,_deny,_deny,_deny,enabled=False)
    if provider=="openai" and type(model) is str and model.startswith("gpt-"):
        return OpenAIResponsesTransport(consume_permit=_deny,reverify_permit=_deny,
            resolve_credential=_deny,verify_usage=_deny,token_count=_deny,
            allowed_models=frozenset({model}),enabled=False,send_once=_deny)
    raise ValueError("A01 provider shape")

@dataclass(frozen=True,slots=True)
class CostReviewOnly:
    """Arithmetic/shape evidence check ONLY, not a charge, receipt or Usage."""
    request_sha256:str
    payload_sha256:str
    response_sha256:str
    upper_bound_microusd:int
    independent_receipt_required:bool=True
    settlement_authorized:bool=False

def check_deepseek_cost_only(request,response,*,approved_config_sha256,
                            approved_tokenizer_sha256,approved_pricing_sha256):
    """Compare raw evidence to exact A01 request and approved price pins.
    The three pins must ultimately come from independent current DB authority,
    not caller claims; this pure check neither resolves nor verifies that authority.
    ProductionUsageReviewer still must independently verify and persist the receipt.
    """
    try:
        if (type(request) is not TransportRequest or request.role!="A01" or
            request.provider!="deepseek" or request.model!=MODEL or
            type(response) is not DeepSeekResponseEvidence or response.model!=MODEL or response.rate_version!=RATE):
            return None
        if not all(_hex(x) for x in (approved_config_sha256,approved_tokenizer_sha256,approved_pricing_sha256,
            response.request_sha256,response.payload_sha256,response.response_id_sha256,response.response_sha256,response.reply_sha256)):
            return None
        payload_sha=sha256(_payload(request)).hexdigest()
        if (response.request_sha256,response.payload_sha256,response.configuration_sha256,response.tokenizer_sha256,response.pricing_sha256)!=(
            request.request_sha256,payload_sha,approved_config_sha256,approved_tokenizer_sha256,approved_pricing_sha256):
            return None
        i,o=response.input_tokens,response.output_tokens
        if type(i) is not int or type(o) is not int or not 1<=i<=request.max_input_tokens or not 1<=o<=request.max_output_tokens or i+o>CONTEXT_TOKENS:
            return None
        # Both the reserved maximum and response bound must fit the exact request.
        maximum=(request.max_input_tokens*INPUT_RATE+request.max_output_tokens*OUTPUT_RATE+999999)//1000000
        actual=(i*INPUT_RATE+o*OUTPUT_RATE+999999)//1000000
        if type(response.upper_bound_microusd) is not int or response.upper_bound_microusd!=actual or actual>maximum or maximum>request.max_cost_microusd:
            return None
        return CostReviewOnly(request.request_sha256,payload_sha,response.response_sha256,actual)
    except Exception:return None

class IndependentA01AcceptanceCustody(ABC):
    """Required real independent custody; no implementation/provision exists here.

    The future separate EVIDENCE and A15 processes must authenticate their own
    current independent memberships, read exact promoted private artifact bytes
    from the custody owner via narrow mediated access and re-read current source
    receipts. Neither worker nor a user-supplied raw artifact/proof can substitute.
    The EVIDENCE receipt, A15 explicit independently checked PASS, queue accept
    and public derived projection remain existing separate authority operations.
    This interface deliberately has no accept, grant, write, token or provider call.
    """
    @abstractmethod
    def read_exact_review_target(self,key,artifact_digest):
        """Current scoped exact target; no generic storage browsing."""
    @abstractmethod
    def read_exact_current_sources(self,key,artifact_digest):
        """Current entitled sources for that exact target under review locks."""

@dataclass(frozen=True,slots=True)
class A01ProductIntegrationReview:
    """Default-off review. No setting or boolean may switch this to execution."""
    def status(self):
        return ("HOLD",(
            "fresh_product_request_independent_current_receipt_required",
            "canonical_dispatch_and_presend_deny_remain",
            "separate_authenticated_provider_gateway_and_ordinary_worker_client_review_required",
            "protected_key_resolver_and_independent_cost_receipt_required",
            "production_role_launch_review_manifest_not_approved",
            "independent_evidence_and_a15_private_custody_required",
            "explicit_a15_pass_and_accept_required",
            "budget_reconciliation_separate_no_ad_spend",
        ))
    def transport(self,provider,model):return closed_ordinary_transport(provider,model)
