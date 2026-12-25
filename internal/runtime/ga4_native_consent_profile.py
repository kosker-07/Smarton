"""Compile an independent reviewed GA4 native consent profile; no live activation.

The mapper is deliberately a constant on a dedicated, optional consent-required
client scope; no user attribute, auth query, token request, script or generic
customer-login claim sources action authority. A new action must use a fresh
scope identity and every operator exchange requests explicit native consent.
"""
from copy import deepcopy
from hashlib import sha256
import json
import re
from internal.runtime.ga4_core_consent import (
    ISSUER, CLIENT, REDIRECT, PURPOSE, _policy_pin, action_digest,
)

SCOPE_NAME = "smarton_ga4_consent"
REALM = "smarton-ga4-consent"

def _label(v):
    return type(v) is str and 1 <= len(v) <= 256 and v == v.strip() and all(
        ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in v)

def _hash(v):
    return type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v) is not None

def _decimal(v):
    return type(v) is str and re.fullmatch(r"[1-9][0-9]{0,18}", v) is not None

def _generation(v):
    return type(v) is int and 1 <= v <= 2**53 - 1

def compile_action(fields, expected_scope, policy, consent_peer, generation):
    """Trusted operator input only; verify exact immutable SQL scope commitment.

    fields has exactly the ordered shape of ga4_core_preflight_scope's
    SQL jsonb_build_array digest, not fields collected from an HTTP request.
    """
    if type(fields) not in (list, tuple) or len(fields) != 15:
        raise ValueError("consent review scope unavailable")
    (tenant, subject, reviewer, account, grant, binding, binding_sha,
     credential, credential_sha, prop, stream, platform, timezone,
     source_peer, review_peer) = fields
    if (not all(map(_label, (tenant, subject, reviewer))) or subject == reviewer
        or type(account) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", account)
        or not all(map(_generation, (grant,binding,credential,generation)))
        or not all(map(_hash,(binding_sha,credential_sha,source_peer,review_peer)))
        or source_peer == review_peer or credential_sha != sha256(b"ga4-mvp-viewer").hexdigest()
        or not all(map(_decimal,(prop,stream))) or platform not in ("Android","iOS")
        or type(timezone) is not str or len(timezone)>80
        or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*",timezone)
        or type(expected_scope) is not bytes or len(expected_scope)!=32):
        raise ValueError("consent review scope unavailable")
    scope = sha256(json.dumps(["ga4-core-preflight-v1", *fields], ensure_ascii=False,
                              separators=(", ",": ")).encode("utf-8")).digest()
    if scope != expected_scope:
        raise ValueError("consent review scope mismatch")
    action=action_digest(scope,generation,consent_peer,_policy_pin(policy,tenant,subject),tenant,subject)
    presentation=(f"Read-only aggregate GA4 sessions. Property {prop}; stream {stream}; "
                  f"account {account}; platform {platform}; time zone {timezone}. "
                  "No settings changes, publication, or advertising spend. "
                  f"Review generation {generation}; action {action.hex()}.")
    claim={"decision":"approve","actionSha256":action.hex(),"purpose":PURPOSE}
    config={"name":SCOPE_NAME,"protocol":"openid-connect","description":"SMARTon reviewed GA4 read-only action",
        "attributes":{"include.in.token.scope":"true","display.on.consent.screen":"true",
                      "consent.screen.text":presentation},
        "protocolMappers":[{"name":"smarton-reviewed-action-constant","protocol":"openid-connect",
            "protocolMapper":"oidc-hardcoded-claim-mapper","consentRequired":False,
            "config":{"claim.name":"smarton_ga4_consent","claim.value":json.dumps(claim,separators=(",",":"),sort_keys=True),
                      "jsonType.label":"JSON","id.token.claim":"true","access.token.claim":"false",
                      "userinfo.token.claim":"false","introspection.token.claim":"false"}}]}
    return action,presentation,config

def inactive_realm(base):
    """Separate consent realm and confidential client, initially disabled.

    The native MFA flow must come from the exact reviewed customer realm.
    This compiler does not grant activation or add a user or secret.
    """
    if (type(base) is not dict or sha256(json.dumps(base,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()!="084a9bf28676e93a24175bfea47a694f5bb67624472add4568811ed94f909fb2"
        or base.get("realm")!="smarton-customers" or base.get("enabled") is not False
        or base.get("users")!=[] or len(base.get("clients",[]))!=1
        or base["clients"][0].get("clientId")!="smarton-customer-panel"
        or base["clients"][0].get("enabled") is not False or "secret" in base["clients"][0]
        or base.get("browserFlow")!="smarton-customer-browser"
        or base.get("identityProviders")!=[] or base.get("identityProviderMappers")!=[]):
        raise ValueError("unreviewed native realm")
    realm=deepcopy(base)
    realm.update(realm=REALM,displayName="SMARTon GA4 consent approval")
    client=realm["clients"][0]
    client.update(clientId=CLIENT,name="SMARTon GA4 read-only consent",
                  consentRequired=True,redirectUris=[REDIRECT],optionalClientScopes=[])
    # No generic or caller-selected scope. Explicit native MFA and PKCE remain.
    if (client.get("defaultClientScopes")!=["basic","acr"] or client.get("publicClient") is not False
        or client.get("standardFlowEnabled") is not True or client.get("directAccessGrantsEnabled") is not False
        or client.get("implicitFlowEnabled") is not False or client.get("serviceAccountsEnabled") is not False
        or client.get("fullScopeAllowed") is not False or client.get("attributes",{}).get("pkce.code.challenge.method")!="S256"
        or client.get("attributes",{}).get("minimum.acr.value")!="2"):
        raise ValueError("unreviewed consent client")
    return realm
