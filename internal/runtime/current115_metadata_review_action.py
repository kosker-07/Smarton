"""Trusted metadata reviewer UI action boundary, with no HTTP route or store.

A protected application must supply authenticated reviewer identity and a real
durable one-shot UI state/action store. No built-in memory fallback, no
caller-supplied action digest, no auto-approval on login. Synthetic tests use
a deliberately non-durable fake store only.
"""
from dataclasses import dataclass
from hashlib import sha256
import hmac,json,re,secrets,time
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
from internal.runtime.current115_metadata_reviewer_identity import ReviewChallenge,ReviewAction,APPROVE,action_commitment

DENY="DENY_METADATA_ONLY"
def _sha(raw):return sha256(raw).hexdigest()
def _token(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",v) is not None
def _need(v):
    if v is not True:raise ValueError("metadata reviewer action unavailable")

@dataclass(frozen=True,slots=True,repr=False)
class PendingAction:
    state_sha:str
    csrf_sha:str
    challenge:ReviewChallenge
    expires_at:int

@dataclass(frozen=True,slots=True,repr=False)
class ReviewForm:
    state_token:str
    csrf_token:str
    display:dict
    expires_at:int

def _authenticated(identity,challenge):
    return type(identity) is VerifiedIdentity and identity.mfa is True and (identity.tenant,identity.subject)==(challenge.tenant,challenge.reviewer_actor)

class MetadataReviewActionService:
    """Actual trusted UI side must implement these durable atomic store calls:
    open_state(state), lookup_state(state_sha), consume_and_record(state,action),
    consume_denial(state), load_action(challenge). No raw token/record supplied
    by browser, and no fallback when the store is absent.
    """
    def __init__(self,store,*,clock=time.time):
        _need(callable(clock) and all(callable(getattr(store,n,None)) for n in
            ("open_state","lookup_state","consume_and_record","consume_denial","load_action")))
        self._store=store;self._clock=clock

    def open(self,*,identity,challenge,canonical_record):
        """Render exact nonsecret stored intent and open one-shot UI state."""
        try:
            now=int(self._clock())
            _need(type(challenge) is ReviewChallenge and _authenticated(identity,challenge) and now<challenge.expires_at)
            _need(type(canonical_record) is bytes and _sha(canonical_record)==challenge.intent_sha)
            doc=json.loads(canonical_record.decode("ascii"))
            _need(type(doc) is dict and set(doc)=={"purpose","intent"})
            parsed=prepare_review_intent(doc["intent"],now=now)
            _need(parsed.canonical_record==canonical_record)
            v=doc["intent"]
            _need((v["tenant_id"],v["subject"],v["proposed_metadata_reviewer_actor"],v["owner_actor"],v["operator_actor"],
                v["worker_actor"],v["launch_reviewer_actor"],v["proposed_broker_actor"])==
                (challenge.tenant,challenge.customer_subject,challenge.reviewer_actor,challenge.owner_actor,challenge.operator_actor,
                 challenge.worker_actor,challenge.launch_reviewer_actor,challenge.broker_actor))
            _need(challenge.expires_at<=v["requested_review_until"])
            state_token,csrf_token=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
            until=min(challenge.expires_at,now+120)
            state=PendingAction(_sha(state_token.encode("ascii")),_sha(csrf_token.encode("ascii")),challenge,until)
            _need(self._store.open_state(state) is True)
            # The application must display this exact scope and explicit choice.
            # It contains only validated labels, digests and bounds, no raw key.
            display={"purpose":"SMARTON_A01_METADATA_ONLY_REVIEW","intent_sha":challenge.intent_sha,
                "intent":dict(v),"choices":[APPROVE,DENY],"execution_authorized":False,"legacy_binding_authorized":False}
            return ReviewForm(state_token,csrf_token,display,until)
        except Exception:return None

    def submit(self,*,identity,challenge,state_token,csrf_token,choice):
        """Only trusted server session + exact stored state + explicit choice."""
        try:
            now=int(self._clock())
            _need(type(challenge) is ReviewChallenge and _authenticated(identity,challenge) and _token(state_token) and _token(csrf_token))
            _need(choice in (APPROVE,DENY))
            state_sha=_sha(state_token.encode("ascii"));csrf_sha=_sha(csrf_token.encode("ascii"))
            state=self._store.lookup_state(state_sha)
            _need(type(state) is PendingAction and state.state_sha==state_sha and state.challenge==challenge)
            _need(hmac.compare_digest(state.csrf_sha,csrf_sha) and now<state.expires_at<=challenge.expires_at)
            if choice==DENY:
                # Explicit denial consumes the same one-shot UI state; no action.
                self._store.consume_denial(state)
                return False
            digest=action_commitment(tenant=challenge.tenant,actor=challenge.reviewer_actor,intent_sha=challenge.intent_sha,
                nonce_sha=challenge.nonce_sha,policy_sha=challenge.identity_policy_sha,expires_at=state.expires_at)
            action=ReviewAction(challenge.tenant,challenge.reviewer_actor,challenge.intent_sha,challenge.nonce_sha,
                challenge.identity_policy_sha,APPROVE,state.expires_at,digest)
            # Store operation must atomically compare current pending state,
            # consume it and persist the action; no caller-injected digest.
            return self._store.consume_and_record(state,action) is True
        except Exception:return False

    def load(self,challenge):
        """Exact stored successful action lookup only; never construct consent."""
        try:
            _need(type(challenge) is ReviewChallenge)
            action=self._store.load_action(challenge)
            _need(type(action) is ReviewAction and action.choice==APPROVE and self._clock()<action.expires_at<=challenge.expires_at)
            _need((action.tenant,action.actor,action.intent_sha,action.nonce_sha,action.policy_sha)==
                (challenge.tenant,challenge.reviewer_actor,challenge.intent_sha,challenge.nonce_sha,challenge.identity_policy_sha))
            _need(action.action_sha==action_commitment(tenant=action.tenant,actor=action.actor,intent_sha=action.intent_sha,
                nonce_sha=action.nonce_sha,policy_sha=action.policy_sha,expires_at=action.expires_at))
            return action
        except Exception:return None
