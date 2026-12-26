"""Framework-neutral protected metadata-review UI route composition.

No listener, actual browser session, IdP endpoint, token exchange or activation.
Trusted dedicated fixture/server middleware supplies the verified reviewer
identity and server-owned challenge nonce. Browser form has no actor, tenant,
intent, action digest, key, URL, epoch or provider control.
"""
from dataclasses import dataclass
from html import escape
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_metadata_application_repository import MetadataReviewerRepository
from internal.runtime.current115_metadata_reviewer_identity import APPROVE
from internal.runtime.current115_metadata_review_action import DENY

DECISION_PATH="/review/metadata/decision"
CALLBACK_PATH="/review/oidc/callback"
@dataclass(frozen=True,slots=True,repr=False)
class UIResponse:
    status:int
    state:str
    html:str|None=None

class MetadataReviewUI:
    """Protected dedicated service composition; no general HTTP auth route."""
    def __init__(self,repository,*,enabled=False):
        if type(repository) is not MetadataReviewerRepository or type(enabled) is not bool:raise ValueError("metadata reviewer UI unavailable")
        self._repository=repository;self._enabled=enabled
    def get_decision(self,*,path,identity,server_nonce):
        if not self._enabled or path!=DECISION_PATH or type(identity) is not VerifiedIdentity or identity.mfa is not True:return UIResponse(403,"HOLD")
        form=self._repository.open_form(identity=identity,expected_nonce=server_nonce)
        if form is None:return UIResponse(403,"HOLD")
        v=form.display["intent"]
        fields=(("Tenant",v["tenant_id"]),("Customer scope",v["subject"]),("Stage",v["stage"]),
            ("Native request",v["request_key"]),("Mapped job",v["job_id"]),("Independent reviewer",v["proposed_metadata_reviewer_actor"]),
            ("Proposed metadata broker",v["proposed_broker_actor"]),("Configuration reviewer",v["configuration_reviewer_actor"]),
            ("Held amount (minor)",v["held_amount_minor"]),("Reserved (micro USD)",v["reserved_microusd"]),
            ("Manifest commitment",v["manifest_sha"]),("Launch commitment",v["launch_sha"]),("Request commitment",v["request_sha"]),
            ("Plan commitment",v["plan_sha"]),("Source commitment",v["source_sha"]),("Configuration commitment",v["configuration_sha"]),
            ("Hold commitment",v["hold_commitment_sha"]),("Reference commitment",v["credential_ref_commitment_sha"]),
            ("Review expires",form.expires_at),("Intent commitment",form.display["intent_sha"]))
        rows="".join("<dt>"+escape(a)+"</dt><dd>"+escape(str(b))+"</dd>" for a,b in fields)
        html='<!doctype html><html lang="en"><meta charset="utf-8"><title>Metadata-only review</title><main><h1>Metadata-only review</h1><p>No provider call, credential release, legacy broker binding or execution permission.</p><dl>'+rows+'</dl><form method="POST" action="'+DECISION_PATH+'"><input type="hidden" name="state_token" value="'+escape(form.state_token,quote=True)+'"><input type="hidden" name="csrf_token" value="'+escape(form.csrf_token,quote=True)+'"><button name="choice" value="'+APPROVE+'">Approve metadata review only</button><button name="choice" value="'+DENY+'">Reject</button></form></main></html>'
        return UIResponse(200,"AWAIT_EXPLICIT_ACTION",html)
    def post_decision(self,*,path,identity,server_nonce,form):
        if not self._enabled or path!=DECISION_PATH or type(identity) is not VerifiedIdentity or identity.mfa is not True:return UIResponse(403,"HOLD")
        if type(form) is not dict or set(form)!={"state_token","csrf_token","choice"} or form["choice"] not in (APPROVE,DENY):return UIResponse(400,"HOLD")
        accepted=self._repository.submit_action(identity=identity,expected_nonce=server_nonce,state_token=form["state_token"],csrf_token=form["csrf_token"],choice=form["choice"])
        if accepted is not True:return UIResponse(200,"NO_APPROVAL_OR_HOLD","<p>No approval recorded or action unavailable. No metadata decision has been authorized by this response.</p>")
        return UIResponse(200,"STEP_UP_REQUIRED","<p>Explicit metadata-only action stored. Complete independent step-up authentication; no reviewer decision or execution authorization yet.</p>")
    def complete_step_up(self,*,path,token,server_nonce):
        """Only trusted state/PKCE validated dedicated callback may call."""
        if not self._enabled or path!=CALLBACK_PATH:return UIResponse(403,"HOLD")
        result=self._repository.review(token=token,expected_nonce=server_nonce)
        if result.state=="REVIEW_COMMITTED":
            return UIResponse(200,"METADATA_REVIEW_COMMITTED","<p>Independent metadata-only reviewer decision recorded. No provider call, enrollment epoch or transport permission.</p>")
        return UIResponse(403,"HOLD","<p>Metadata review unconfirmed. Do not retry automatically.</p>")

class NativeMetadataReviewUI(MetadataReviewUI):
    """Dedicated native fixture composition; generic mock profile cannot run it."""
    def __init__(self,repository,*,enabled=False):
        if enabled and (type(repository) is not MetadataReviewerRepository or repository.native_review_policy_sha is None):
            raise ValueError("exact native metadata reviewer policy required")
        super().__init__(repository,enabled=enabled)
