"""Offline, independently pinned customer-IdP policy compiler.

Never discovers a provider, contacts an endpoint, creates an account, applies
tenant onboarding or accepts credentials. It prepares only the existing
customer runtime's policy file from separately reviewed public signing keys
and immutable external-sub bindings.
"""
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.public_oidc import ProviderPolicy

ISSUER="https://identity.smarton.4you-tech.com/realms/smarton-customers"
CLIENT="smarton-customer-panel"
REF="smarton-customer"
HEX=re.compile(r"[a-f0-9]{64}",re.ASCII)
KID=re.compile(r"[A-Za-z0-9_-]{1,128}",re.ASCII)
MAX=131072

def need(condition):
    if not condition:raise ValueError("customer IdP policy HOLD")

def load(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX)
    def unique(pairs):
        value=dict(pairs);need(len(value)==len(pairs));return value
    def reject(_):need(False)
    obj=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject)
    need(type(obj) is dict)
    return obj

def digest(raw):return sha256(raw).hexdigest()

def verified_policy(jwks_raw,bindings_raw,review_raw,review_sha):
    """Returns private output with public RSA keys, separately vetted bindings.

    Digest concordance is not proof that a person granted approval. The
    caller must obtain independent signed/reviewed onboarding and key
    evidence, including the actual expected digest, outside this compiler.
    """
    from jwt.algorithms import RSAAlgorithm
    need(type(review_sha) is str and HEX.fullmatch(review_sha) is not None)
    review=load(review_raw);need(hmac.compare_digest(digest(review_raw),review_sha))
    need(set(review)=={"schema","issuer","client_id","provider_ref","mfa_acr","jwks_sha256","bindings_sha256","vetted_kids"})
    need(type(review["schema"]) is int and review["schema"]==1 and
         (review["issuer"],review["client_id"],review["provider_ref"],review["mfa_acr"])==(ISSUER,CLIENT,REF,["2"]))
    need(type(review["jwks_sha256"]) is str and HEX.fullmatch(review["jwks_sha256"]) is not None and
         type(review["bindings_sha256"]) is str and HEX.fullmatch(review["bindings_sha256"]) is not None)
    need(hmac.compare_digest(digest(jwks_raw),review["jwks_sha256"]) and hmac.compare_digest(digest(bindings_raw),review["bindings_sha256"]))
    vetted=review["vetted_kids"];need(type(vetted) is list and 1<=len(vetted)<=32)
    need(all(type(k) is str and KID.fullmatch(k) for k in vetted) and len(set(vetted))==len(vetted))
    jwks=load(jwks_raw);need(set(jwks)=={"keys"} and type(jwks["keys"]) is list and 1<=len(jwks["keys"])<=64)
    seen=set();keys={}
    for item in jwks["keys"]:
        need(type(item) is dict and not (set(item)&{"d","p","q","dp","dq","qi","oth","k"}))
        kid=item.get("kid");need(type(kid) is str and KID.fullmatch(kid) and kid not in seen);seen.add(kid)
        if kid not in vetted:continue
        need(item.get("kty")=="RSA" and item.get("use")=="sig" and item.get("alg")=="RS256")
        need(type(item.get("n")) is str and type(item.get("e")) is str)
        key=RSAAlgorithm.from_jwk({k:item[k] for k in ("kty","n","e")})
        need(key.key_size>=2048)
        keys[kid]=key
    need(set(keys)==set(vetted))
    binding_doc=load(bindings_raw)
    need(set(binding_doc)=={"schema","bindings"} and type(binding_doc["schema"]) is int and binding_doc["schema"]==1)
    rows=binding_doc["bindings"];need(type(rows) is list and 1<=len(rows)<=256)
    mappings={};identities=set()
    for row in rows:
        need(type(row) is dict and set(row)=={"external_sub","tenant","subject","approved_enrollment_sha256"})
        external=row["external_sub"];need(type(external) is str and 0<len(external)<=256 and external not in mappings)
        evidence=row["approved_enrollment_sha256"];need(type(evidence) is str and HEX.fullmatch(evidence))
        binding=SubjectBinding(row["tenant"],row["subject"])
        pair=(binding.tenant,binding.subject);need(pair not in identities);identities.add(pair)
        mappings[external]=binding
    endpoints={ "issuer":ISSUER,"authorization_endpoint":ISSUER+"/protocol/openid-connect/auth",
        "token_endpoint":ISSUER+"/protocol/openid-connect/token","jwks_endpoint":ISSUER+"/protocol/openid-connect/certs",
        "client_id":CLIENT,"provider_ref":REF,"mfa_acr":["2"]}
    # Validate the actual product verifier constructor with exact source policy.
    ProviderPolicy(**{k:v for k,v in endpoints.items() if k!="mfa_acr"},keys=keys,bindings=mappings,mfa_acr=frozenset({"2"}))
    return {**endpoints,"keys":{k:v.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode("ascii") for k,v in keys.items()},
            "bindings":{k:{"tenant":v.tenant,"subject":v.subject} for k,v in mappings.items()}}

def main():
    need(len(sys.argv)==1 and os.environ.get("SMARTON_CUSTOMER_IDP_POLICY_COMPILE_ENABLE")=="1")
    root=Path("/run/smarton-customer-idp-policy")
    st=root.lstat();need(stat.S_ISDIR(st.st_mode) and not root.is_symlink() and root.resolve(strict=True)==root and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700)
    def read(name):
        fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=MAX)
            raw=f.read(MAX+1);need(len(raw)==s.st_size);return raw
    policy=verified_policy(read("vetted-jwks.json"),read("approved-bindings.json"),read("review.json"),os.environ.get("SMARTON_CUSTOMER_IDP_POLICY_REVIEW_SHA256"))
    data=json.dumps(policy,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    fd=os.open(root/"smarton-oidc-policy.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    print("offline customer policy prepared; real enrollment and launch still HOLD")

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("customer IdP policy HOLD") from None
