"""Dormant exact four-role credential transition evidence; synthetic only.

Existing reviewed local peer helper exposes verifier hashes, not raw
verifiers; its SQL argv transport cannot carry password/verifier values.
A separately reviewed fixed private local transaction adapter is REQUIRED.
No credential read, generation, SQL mutation, grant, peer or host I/O is
enabled here. Never capture or reuse old plaintext. If exact restoration
cannot be established, retire the entire owned disposable scratch.
"""
from dataclasses import dataclass
from hashlib import sha256
import base64,json,re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import AUTH_ROLES,AuthOnlyProjection,hex64,canonical

DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_AUTH_VERIFIER_CUSTODY_V1\0"
ROLES=tuple(sorted(AUTH_ROLES))
def need(ok):
    if ok is not True:raise ValueError("fresh auth role transition HOLD")
def digest(value):return sha256(value).hexdigest()
def gate():
    raise ValueError("fresh auth credential actual transaction HOLD")

def _scope(projection):
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and projection.roles==AUTH_ROLES)
    values=(projection.binding_sha,projection.phase1_commitment,projection.material_sha,projection.app_material_sha,projection.fresh_identity_sha,projection.native_policy_sha,projection.role_baseline_sha,projection.catalogue_sha)
    need(all(hex64(x) for x in values) and type(projection.expires_at) is int)
    return digest(canonical(dict(binding_sha=values[0],phase1_commitment=values[1],material_sha=values[2],app_material_sha=values[3],fresh_identity_sha=values[4],native_policy_sha=values[5],role_baseline_sha=values[6],catalogue_sha=values[7],expires_at=projection.expires_at)))

def _scram_verifier(value):
    # Format check only, no password recovery or derivation. Exact original
    # archived SCRAM string must survive byte-for-byte; never normalize it.
    need(type(value) is str and 0<len(value)<=256)
    m=re.fullmatch(r"SCRAM-SHA-256\$([1-9][0-9]{0,6}):([A-Za-z0-9+/=]{1,128})\$([A-Za-z0-9+/=]{1,64}):([A-Za-z0-9+/=]{1,64})",value)
    need(m is not None and 4096<=int(m[1])<=1000000)
    def dec(s):
        try:v=base64.b64decode(s,validate=True)
        except Exception:raise ValueError("fresh auth verifier format HOLD") from None
        need(base64.b64encode(v).decode("ascii")==s);return v
    need(16<=len(dec(m[2]))<=64 and len(dec(m[3]))==len(dec(m[4]))==32)
    return value

def _exact_verifier_hashes(values):
    need(type(values) is dict and set(values)==AUTH_ROLES)
    return tuple((role,digest(_scram_verifier(values[role]).encode("ascii"))) for role in ROLES)

@dataclass(frozen=True,slots=True,repr=False)
class RoleCredentialBaseline:
    scope_sha:str
    # Independently observed aggregate of all role flags/config, all role
    # membership and database/object ACL. Excludes only password bytes.
    role_flags_sha:str
    catalogue_sha:str
    # Independently observed aggregate of all NON-target role verifiers.
    # No individual non-target verifier or hash leaves the database observer.
    other_verifiers_sha:str
    target_verifier_hashes:tuple
    password_count:int
    network_clients:int
    execution_authorized:bool=False

def accept_baseline(projection,baseline):
    """Pure metadata predicate only; baseline must be independently read."""
    need(type(baseline) is RoleCredentialBaseline and baseline.execution_authorized is False and baseline.scope_sha==_scope(projection))
    need(all(hex64(x) for x in (baseline.role_flags_sha,baseline.catalogue_sha,baseline.other_verifiers_sha)) and baseline.catalogue_sha==projection.catalogue_sha)
    need(type(baseline.target_verifier_hashes) is tuple and len(baseline.target_verifier_hashes)==4 and tuple(x[0] for x in baseline.target_verifier_hashes)==ROLES)
    need(all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in baseline.target_verifier_hashes))
    need(type(baseline.password_count) is int and baseline.password_count==19 and type(baseline.network_clients) is int and baseline.network_clients==0)
    return baseline

def verify_transition(projection,original,current,*,fresh_target_hashes,restored):
    """Pure full restoration/transition comparison, never authority."""
    old=accept_baseline(projection,original);new=accept_baseline(projection,current)
    need(type(restored) is bool and type(fresh_target_hashes) is tuple and len(fresh_target_hashes)==4 and tuple(x[0] for x in fresh_target_hashes)==ROLES and all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in fresh_target_hashes))
    old_hashes={x[1] for x in old.target_verifier_hashes};fresh_hashes={x[1] for x in fresh_target_hashes}
    need(len(fresh_hashes)==4 and fresh_hashes.isdisjoint(old_hashes))
    need((new.role_flags_sha,new.catalogue_sha,new.other_verifiers_sha)==(old.role_flags_sha,old.catalogue_sha,old.other_verifiers_sha))
    need(new.target_verifier_hashes==(old.target_verifier_hashes if restored else fresh_target_hashes))
    return True

@dataclass(frozen=True,slots=True,repr=False)
class SealedVerifierFixture:
    # Opaque authenticated ciphertext, hash-only metadata. Encryption key
    # remains only in the exact future root process; not stored/exported here.
    scope_sha:str
    baseline_sha:str
    nonce:bytes
    ciphertext:bytes
    execution_authorized:bool=False

def _baseline_bytes(value):
    return canonical(dict(scope_sha=value.scope_sha,role_flags_sha=value.role_flags_sha,catalogue_sha=value.catalogue_sha,other_verifiers_sha=value.other_verifiers_sha,target_verifier_hashes=[list(x) for x in value.target_verifier_hashes],password_count=value.password_count,network_clients=value.network_clients,execution_authorized=False))

def seal_synthetic_fixture(projection,baseline,*,old_verifiers,key,nonce):
    """Pure synthetic fixture primitive; no file, database or actual reads."""
    old=accept_baseline(projection,baseline)
    need(type(key) is bytes and len(key)==32 and type(nonce) is bytes and len(nonce)==12)
    need(_exact_verifier_hashes(old_verifiers)==old.target_verifier_hashes)
    raw=canonical(old_verifiers);meta=_baseline_bytes(old)
    sealed=AESGCM(key).encrypt(nonce,raw,DOMAIN+meta)
    return SealedVerifierFixture(old.scope_sha,digest(meta),nonce,sealed)

def verify_sealed_synthetic_fixture(projection,baseline,fixture,*,key):
    """Authenticate exact sealed bytes and compare hashes, never return raw."""
    old=accept_baseline(projection,baseline);meta=_baseline_bytes(old)
    need(type(fixture) is SealedVerifierFixture and fixture.execution_authorized is False and (fixture.scope_sha,fixture.baseline_sha)==(old.scope_sha,digest(meta)))
    need(type(key) is bytes and len(key)==32 and type(fixture.nonce) is bytes and len(fixture.nonce)==12 and type(fixture.ciphertext) is bytes and 16<len(fixture.ciphertext)<=2048)
    try:raw=AESGCM(key).decrypt(fixture.nonce,fixture.ciphertext,DOMAIN+meta)
    except Exception:raise ValueError("fresh auth sealed fixture HOLD") from None
    def unique(pairs):
        out={}
        for k,v in pairs:need(k not in out);out[k]=v
        return out
    values=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(canonical(values)==raw and _exact_verifier_hashes(values)==old.target_verifier_hashes)
    del raw,values
    return True

def install_fresh_auth_role_credentials(*,work_fd,lock_fd,approval_fd,signature_fd,public_fd):
    # HOLD before actual verifier capture/SQL. Existing old-panel peer admin
    # is retired and argv SQL bridge cannot carry credentials. Require a
    # separately reviewed root-only fixed stdin transaction + no server logs,
    # fixed lock, exact same-live baseline, atomic four-password-only update,
    # private one-shot sealed custody and readback. No role/SQL input accepted.
    gate()

def restore_fresh_auth_role_credentials(*,work_fd,lock_fd):
    # HOLD before actual restore. Exact reaped peer/app session revoked,
    # zero network clients, same original runtime, private custody, exactly
    # old four verifier bytes, all other role/ACL commitments unchanged.
    # Failed proof means retire entire isolated scratch, never report restored.
    gate()
