"""Fixed synthetic metadata-reviewer native authentication contract.

Identity only, no enrollment or approval. The future separately reviewed UI
must independently persist the initial auth challenge, the explicit decision
action receipt and a separate post-action step-up challenge; authenticate only
after actual code/state/PKCE exchange. Caller-supplied identity/role/choice is
not authority. This module never accesses a database, network, secret root,
provider, transport or customer/owner/GA4 session.
"""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID
import json,re,time
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding,_object
from internal.auth.session import VerifiedIdentity

ROOT=Path(__file__).resolve().parents[2]
MANIFEST="deploy/smarton/customer-current115-metadata-reviewer-identity-fixture.review.json"
MANIFEST_BLOB="a6adacd9e10207d893dbed10c41390aaf69593dd"
REALM="smarton-metadata-reviewers-fixture"
ISSUER="https://identity.metadata-reviewer.smarton.invalid/realms/"+REALM
AUDIENCE="smarton-metadata-review-v1"
CALLBACK="https://metadata-reviewer.smarton.invalid/review/oidc/callback"
ACTION_PATH="/review/metadata/decision"
CHOICES=frozenset(("APPROVE_METADATA_ONLY","DENY_METADATA_ONLY"))
INITIAL_AUTH="INITIAL_AUTH"
DECISION_STEP_UP="DECISION_STEP_UP"
AUTH_PURPOSES=frozenset((INITIAL_AUTH,DECISION_STEP_UP))
_LABEL=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}",re.ASCII)
_OPAQUE=re.compile(r"[A-Za-z0-9_-]{32,128}",re.ASCII)
_PKCE=re.compile(r"[A-Za-z0-9_-]{43}",re.ASCII)
_AUTHORITY_CLAIMS=frozenset(("metadata_decision","review_decision","metadata_review_decision","approved","approval","reviewer_actor","action_receipt","state_token","csrf_token","broker_epoch","smarton_action_digest"))

def _need(ok):
    if ok is not True:raise ValueError("native metadata reviewer scope HOLD")
def _label(v):return type(v) is str and _LABEL.fullmatch(v) is not None
def _opaque(v):return type(v) is str and _OPAQUE.fullmatch(v) is not None
def _exact(root,path,want):
    p=Path(path);_need(not p.is_absolute() and ".." not in p.parts and re.fullmatch(r"[a-f0-9]{40}",want) is not None)
    p=root/p;_need(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()))
    raw=p.read_bytes();_need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want);return raw
def _pairs(items):
    d={}
    for k,v in items:
        _need(k not in d);d[k]=v
    return d
def validate_closed_profile(root=ROOT):
    """Exact repository bytes only; no live realm or operator approval."""
    root=Path(root).resolve()
    m=json.loads(_exact(root,MANIFEST,MANIFEST_BLOB),object_pairs_hook=_pairs)
    _need(m["state"]=="HOLD" and m["syntheticFixtureOnly"] is True and m["activationAuthorized"] is m["productionReady"] is False)
    _need((m["issuer"],m["client"],m["callback"],m["decisionPath"],set(m["choices"]))==(ISSUER,AUDIENCE,CALLBACK,ACTION_PATH,set(CHOICES)))
    _need(set(m["authenticationPurposes"])==set(AUTH_PURPOSES) and m["authenticationOnly"] is True and m["nativeConsentIsDecision"] is False and m["requireFreshStateNoncePkcePerPurpose"] is True)
    _need(all(v is None for k,v in m["futureIsolatedFixture"].items() if k.startswith("actual")) and m["decisionBoundary"]["grants"] is m["decisionBoundary"]["transport"] is False)
    _need(all(m["decisionBoundary"][k] is None for k in ("actualActionReceipt","actualMetadataDecision","actualBrokerEpoch")))
    _need(len(m["sourcePins"])==6 and len(m["packagePins"])==5)
    for p,d in m["sourcePins"].items():_exact(root,p,d)
    for p,d in m["packagePins"].items():_exact(root,p,d)
    p="deploy/smarton/customer-metadata-reviewer-fixture-idp/smarton-metadata-reviewers-fixture-realm.json"
    realm=json.loads(_exact(root,p,m["packagePins"][p]),object_pairs_hook=_pairs)
    _need(realm["realm"]==REALM and realm["enabled"] is False and realm["sslRequired"]=="all")
    _need(realm["users"]==realm["identityProviders"]==realm["identityProviderMappers"]==[])
    _need(realm["registrationAllowed"] is realm["rememberMe"] is realm["resetPasswordAllowed"] is False)
    _need(len(realm["clients"])==1)
    c=realm["clients"][0]
    _need(c["clientId"]==AUDIENCE and c["enabled"] is False and c["redirectUris"]==[CALLBACK] and c["webOrigins"]==[])
    _need("secret" not in c and c["clientAuthenticatorType"]=="client-secret" and c["protocol"]=="openid-connect" and c["standardFlowEnabled"] is True)
    _need(all(c[k] is False for k in ("publicClient","bearerOnly","implicitFlowEnabled","directAccessGrantsEnabled","serviceAccountsEnabled","authorizationServicesEnabled","fullScopeAllowed","consentRequired")))
    _need(c["attributes"]=={"pkce.code.challenge.method":"S256","id.token.signed.response.alg":"RS256","default.acr.values":"2","minimum.acr.value":"2","use.refresh.tokens":"false"})
    _need(c["defaultClientScopes"]==["basic","acr"] and c["optionalClientScopes"]==[])
    _need(c["protocolMappers"]==[{"name":"smarton-completed-authentication-methods","protocol":"openid-connect","protocolMapper":"oidc-amr-mapper","consentRequired":False,"config":{"id.token.claim":"true","access.token.claim":"false"}}])
    flows=realm["authenticationFlows"]
    _need(realm["browserFlow"]=="smarton-metadata-reviewer-browser" and len(flows)==2 and flows[0]["authenticationExecutions"]==[{"authenticatorFlow":True,"flowAlias":"smarton-metadata-reviewer-mfa","requirement":"CONDITIONAL","priority":10}])
    _need([(x["authenticator"],x["requirement"]) for x in flows[1]["authenticationExecutions"]]==[("conditional-level-of-authentication","REQUIRED"),("auth-username-password-form","REQUIRED"),("auth-otp-form","REQUIRED")])
    _need(realm["authenticatorConfig"][0]["config"]=={"loa-condition-level":"2","loa-max-age":"0"} and realm["authenticatorConfig"][1]["config"]["default.reference.value"]=="pwd" and realm["authenticatorConfig"][2]["config"]["default.reference.value"]=="mfa")
    return {"sourceVerified":True,"state":"HOLD","activationAuthorized":False,"nativeIdentityOnly":True,"syntheticFixtureOnly":True,"actualReviewerIdentity":False,"actualActionReceipt":False,"actualMetadataDecision":False,"brokerEpoch":False,"production":False}

@dataclass(frozen=True,slots=True,repr=False)
class ReviewerBinding:
    """Trusted independently reviewed operator binding, never a request DTO."""
    tenant:str
    external_sub:str
    reviewer_actor:str
    customer_subject:str
    owner_actor:str
    operator_actor:str
    worker_actor:str
    launch_reviewer_actor:str
    a15_reviewer_actor:str
    proposed_broker_actor:str
    def __post_init__(self):
        roles=(self.customer_subject,self.owner_actor,self.operator_actor,self.worker_actor,self.launch_reviewer_actor,self.a15_reviewer_actor,self.proposed_broker_actor)
        _need(all(_label(x) for x in (self.tenant,self.reviewer_actor,*roles)) and self.reviewer_actor not in roles)
        try:_need(type(self.external_sub) is str and str(UUID(self.external_sub))==self.external_sub)
        except (ValueError,AttributeError):raise ValueError("native metadata reviewer scope HOLD") from None

def reviewer_authorization_url(*,purpose,server_state,server_nonce,pkce_challenge):
    """Pure URL from previously persisted server-owned transaction fields.
    The purpose is NEVER passed to the IdP as action authority. The caller
    must independently persist/consume code, state, nonce and S256 verifier
    for initial auth and post-action step-up separately.
    """
    _need(type(purpose) is str and purpose in AUTH_PURPOSES and _opaque(server_state) and _opaque(server_nonce) and type(pkce_challenge) is str and _PKCE.fullmatch(pkce_challenge) is not None and len({server_state,server_nonce,pkce_challenge})==3)
    args={"response_type":"code","client_id":AUDIENCE,"redirect_uri":CALLBACK,"scope":"openid","state":server_state,"nonce":server_nonce,"code_challenge":pkce_challenge,"code_challenge_method":"S256","prompt":"login","max_age":"0","acr_values":"2"}
    return ISSUER+"/protocol/openid-connect/auth?"+urlencode(args)

class ReviewerNativeIdentityVerifier:
    """Dedicated verifier using exact existing ID-token validation.

    No action approval, no role grants. The trusted service MUST already have
    validated state, exact redirect and PKCE code exchange; it must atomically
    redeem the server-owned purpose-specific nonce in its reviewed durable
    store. In-memory redemption is test-only. The caller separately binds the
    actual UI POST receipt and current lease before any metadata decision.
    """
    def __init__(self,*,binding,keys,redeem_nonce,clock=time.time):
        _need(type(binding) is ReviewerBinding and type(keys) is dict and callable(redeem_nonce) and callable(clock))
        self._binding=binding;self._keys=dict(keys);self._redeem=redeem_nonce;self._clock=clock
    def verify(self,token,*,purpose,expected_nonce):
        try:
            if type(purpose) is not str or purpose not in AUTH_PURPOSES or not _opaque(expected_nonce) or type(token) is not str or len(token)>16384:return None
            # Untrusted payload is used ONLY for early refusal; signature,
            # issuer, single audience, nonce, MFA and mapping verified below.
            segments=token.split(".")
            if len(segments)!=3:return None
            raw=_object(segments[1]);amr=raw.get("amr")
            if type(amr) is not list or not all(type(x) is str for x in amr) or set(amr)!={"pwd","mfa"} or len(amr)!=2 or raw.get("acr")!="2" or set(raw)&_AUTHORITY_CLAIMS:return None
            b=self._binding
            verifier=OIDCIdentityVerifier(issuer=ISSUER,audience=AUDIENCE,keys=self._keys,bindings={b.external_sub:SubjectBinding(b.tenant,b.reviewer_actor)},mfa_acr={"2"},redeem_nonce=lambda nonce:self._redeem(purpose,nonce),clock=self._clock,max_auth_age=300,max_token_age=300)
            result=verifier.verify(token,expected_nonce=expected_nonce)
            if type(result) is not VerifiedIdentity or (result.tenant,result.subject,result.mfa)!=(b.tenant,b.reviewer_actor,True):return None
            return result
        except Exception:return None
