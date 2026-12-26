"""Dormant exact bridge: independent browser hash witness to app callback.

The expected metadata comes from the fresh protected browser observation and
reviewed native identity, never from the app callback being compared. Actual
browser lineage, app-state file custody and PG query are still separate gates.
"""
from dataclasses import asdict
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,canonical,digest
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need,hexn
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import FreshCustomerCallbackMetadata
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_browser import FreshBrowserWitness,EVENT,ready_event

def parse_browser_event(raw,*,expected_scope_sha,expected_policy_sha):
    """Pure exact finite format; never evidence of process provenance."""
    need(type(raw) is bytes and raw.startswith(EVENT) and len(raw)==len(EVENT)+9*64+9 and raw.endswith(b"\n"))
    words=raw[len(EVENT):-1].decode("ascii").split(" ")
    need(len(words)==9 and all(hexn(x,64) for x in words))
    w=FreshBrowserWitness(*words[:4],tuple(words[4:]))
    need((w.scope_sha,w.issuer_policy_sha)==(expected_scope_sha,expected_policy_sha) and ready_event(w)==raw)
    return w

def expected_callback(*,browser,binding,phase1,identity,scope_sha,policy_sha,expires_at,now):
    """Pure independent reconstruction, not authentication or decision authority."""
    need(type(browser) is FreshBrowserWitness and type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and type(identity) is NativePrecursorApproval)
    need(phase1.binding_sha==binding.digest and phase1.execution_authorized is False and browser.scope_sha==scope_sha and browser.issuer_policy_sha==policy_sha and hexn(scope_sha,64) and hexn(policy_sha,64))
    need(type(now) is type(expires_at) is int and now<expires_at<=min(now+120,phase1.deadline_us//1_000_000))
    need(parse_approval(identity.raw,expected_sha=identity.digest,now=now)==identity)
    b=binding.record();i=identity.record()
    need((b["tenant"],b["actors"])==(i["tenant"],i["actors"]) and identity.digest!=b["identity_approval_sha"] and policy_sha!=b["native_key_policy_sha"] and expires_at<=i["expires_at"])
    need(len({b["customer_external_sub"],b["reviewer_external_sub"],i["customer_external_sub"],i["reviewer_external_sub"]})==4)
    identity_sha=digest(canonical(dict(purpose="SMARTON_POST_START_CUSTOMER_CALLBACK_V1",approval_sha=identity.digest,policy_sha=policy_sha,
        tenant=b["tenant"],customer_subject=b["actors"]["customer_subject"],external_sub=i["customer_external_sub"],nonce_sha=browser.nonce_sha,mfa=True)))
    return FreshCustomerCallbackMetadata(binding.digest,phase1.commitment,identity.digest,policy_sha,identity_sha,browser.nonce_sha,browser.session_digest_sha,browser.challenge_digests,expires_at)

def verify_callback_record(raw,expected):
    """Fixed exact callback bytes equality. Caller MUST provide independently observed bytes."""
    need(type(expected) is FreshCustomerCallbackMetadata and expected.execution_authorized is False and type(raw) is bytes and 0<len(raw)<=8192 and raw==canonical(asdict(expected)))
    return expected
