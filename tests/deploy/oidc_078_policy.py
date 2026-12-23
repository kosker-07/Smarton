"""Sterile actual ProviderPolicy rejection checks; no network or credentials."""
from dataclasses import replace
from pathlib import Path
import json
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from internal.runtime.public_oidc import ProviderPolicy,PinnedTokenExchange
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.private_oidc_token import load_owner_private_route

raw=json.loads(Path('/run/oidc078-policy.json').read_text())
p=ProviderPolicy(**{k:v for k,v in raw.items() if k not in ('keys','bindings','mfa_acr')},
     keys={k:load_pem_public_key(v.encode('ascii')) for k,v in raw['keys'].items()},
     bindings={k:SubjectBinding(**v) for k,v in raw['bindings'].items()},mfa_acr=frozenset(raw['mfa_acr']))
assert p.issuer=='https://smarton-owner-idp.localhost:8444'
assert p.authorization_endpoint==p.issuer+'/authorize' and p.token_endpoint==p.issuer+'/token' and p.jwks_endpoint==p.issuer+'/jwks'
def deny(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('invalid private policy accepted')
for change in (
    {'issuer':'https://smarton-owner-idp.localhost'},
    {'authorization_endpoint':'https://smarton-owner-idp.localhost:8445/authorize'},
    {'token_endpoint':'https://example.invalid/token'},
    {'jwks_endpoint':'https://smarton-owner-idp.localhost:8444/keys'},
    {'token_endpoint':'https://example.invalid:8444/token'},
):
    deny(lambda:replace(p,**change))
deny(lambda:PinnedTokenExchange(p,client_secret='synthetic-no-credential'))
deny(lambda:load_owner_private_route(p,env={},root=Path('/tmp')))
print('078 exact policy positive; 7 old/mixed/unapproved private policy denials')
