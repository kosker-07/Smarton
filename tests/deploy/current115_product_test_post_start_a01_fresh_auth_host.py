"""Dormant fresh-customer auth-only host projection; synthetic fixture only.

No role grants, credential issuance, host writes, reloads, container launch or
session access. Independent actual host/retirement observations and a distinct
protected fixture approval are required before any future installation.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
import json,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,DB_HOST
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_continued_runtime_profile import root_client_ca,_server_ca
from tests.deploy.current115_product_test_continued_phase_host import INITIAL_IDENT
from tests.deploy.current115_product_test_business_scratch import sha_scratch
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import AUTH_ROLES,parse_auth_material

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_SIGNATURE_V1\0"
CLIENT_CN="product-test-post-start-fresh-auth-client-ca"
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","phase1_commitment","original_deadline_us","fresh_identity_sha","native_policy_sha","material_sha","peer_ip","peer_image_id","server_ca_sha","client_ca_sha","client_crl_sha","old_client_spki","root_public_sha","initial_hashes","initial_ident_sha","role_baseline_sha","catalogue_sha","expires_at","fixture_only","auth_only","execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized"))
CONFIG_NAMES=frozenset(("pg_hba.conf","client-ca.pem","client-crl.pem"))
REVIEWED_FRESH_AUTH_HOST_PINS=()

def need(ok):
    if ok is not True:raise ValueError("fresh customer auth-only host HOLD")
def digest(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def _unique(items):
    result={}
    for k,v in items:need(k not in result);result[k]=v
    return result
def gate():
    raise ValueError("fresh auth host actual gate HOLD")

def _render_hba(peer_ip):
    # Fixed archived role names; no requester or business/agent role.
    need(type(peer_ip) is str and str(IPv4Address(peer_ip))==peer_ip)
    need(AUTH_ROLES==frozenset(("oidc_challenge_runtime","session_issuer","session_resolver","session_revoker")))
    lines=("local smarton smarton_admin peer map=product_test_business_local","local all all reject",
           "hostssl smarton "+",".join(sorted(AUTH_ROLES))+" "+peer_ip+"/32 scram-sha-256 clientcert=verify-full",
           "host all all 0.0.0.0/0 reject","host all all ::0/0 reject")
    return ("\n".join(lines)+"\n").encode("ascii")

@dataclass(frozen=True,slots=True,repr=False)
class AuthOnlyProjection:
    binding_sha:str
    phase1_commitment:str
    fresh_identity_sha:str
    native_policy_sha:str
    material_sha:str
    peer_ip:str
    peer_image_id:str
    initial_hashes:tuple
    initial_ident_sha:str
    role_baseline_sha:str
    catalogue_sha:str
    hba:bytes
    client_ca:bytes
    client_crl:bytes
    expires_at:int
    roles:frozenset=AUTH_ROLES
    execution_authorized:bool=False

def verify_signed_projection(*,raw,signature,public,expected_sha,expected_public_sha,binding,scratch,phase1,facts,identity,native_policy_sha,material_raw,server_ca,client_ca,client_crl,now):
    """Pure exact signature/material/retirement comparison; not live authority."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.execution_authorized is False and type(facts) is RetiredPhaseOneFacts and facts.execution_authorized is False and type(facts.phase1) is PhaseOneRetiredObservation and facts.phase1.execution_authorized is False and facts.phase1.phase1==phase1)
    need(type(identity) is NativePrecursorApproval and type(now) is int and type(raw) is bytes and 0<len(raw)<=16384)
    need(hex64(expected_sha) and digest(raw)==expected_sha and type(public) is bytes and len(public)==32 and digest(public)==expected_public_sha and type(signature) is bytes and len(signature)==64)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_unique);need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("fresh auth host signature HOLD") from None
    b=binding.record();need(phase1.binding_sha==binding.digest and b["scratch_identity_commitment_sha"]==sha_scratch(scratch))
    need((v["purpose"],v["binding_sha"],v["scratch_sha"],v["phase1_commitment"],v["original_deadline_us"],v["fresh_identity_sha"],v["native_policy_sha"],v["root_public_sha"])==(PURPOSE,binding.digest,sha_scratch(scratch),phase1.commitment,phase1.deadline_us,identity.digest,native_policy_sha,expected_public_sha))
    need(all(v[k] is True for k in ("fixture_only","auth_only")) and all(v[k] is False for k in ("execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized")))
    until=v["expires_at"];need(type(until) is int and now<until<=min(now+120,phase1.deadline_us//1_000_000,identity.record()["expires_at"]))
    need(b["business_db_host"]==DB_HOST and (b["business_db_ip"],b["customer_business_ip"],b["business_cidr"])==(scratch["db_ip"],scratch["customer_business_ip"],scratch["private_cidr"]))
    fresh=identity.record()
    need(identity.digest!=b["identity_approval_sha"] and (fresh["tenant"],fresh["actors"])==(b["tenant"],b["actors"]))
    need(fresh["customer_external_sub"]!=fresh["reviewer_external_sub"] and not {fresh["customer_external_sub"],fresh["reviewer_external_sub"]}&{b["customer_external_sub"],b["reviewer_external_sub"]})
    need(fresh["identity_db_cluster"]!=scratch["cluster_identifier"])
    network=IPv4Network(scratch["private_cidr"],strict=True);peer=v["peer_ip"]
    fresh_db=IPv4Network(fresh["db_cidr"],strict=True);fresh_ui=IPv4Network(fresh["ui_cidr"],strict=True)
    need(not network.overlaps(fresh_db) and not network.overlaps(fresh_ui) and not fresh_db.overlaps(fresh_ui))
    need(peer==b["customer_business_ip"] and type(peer) is str and str(IPv4Address(peer))==peer and IPv4Address(peer) in network and peer not in (scratch["db_ip"],scratch["reviewer_business_ip"]))
    need(type(v["peer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["peer_image_id"]) is not None)
    need(v["initial_hashes"]==dict(facts.initial_hashes) and set(v["initial_hashes"])==CONFIG_NAMES and all(hex64(x) for x in v["initial_hashes"].values()))
    need((v["initial_ident_sha"],v["role_baseline_sha"],v["catalogue_sha"])==(facts.initial_ident_sha,facts.role_baseline_sha,facts.catalogue_sha) and digest(INITIAL_IDENT)==facts.initial_ident_sha)
    need(all(hex64(v[k]) for k in ("server_ca_sha","client_ca_sha","client_crl_sha","old_client_spki","material_sha","native_policy_sha")))
    need(v["client_ca_sha"]!=v["initial_hashes"]["client-ca.pem"] and v["client_crl_sha"]!=v["initial_hashes"]["client-crl.pem"] and digest(client_crl)==v["client_crl_sha"])
    server_spki=_server_ca(server_ca,v["server_ca_sha"],now)
    fresh_spki=root_client_ca(client_ca,client_crl,expected_sha=v["client_ca_sha"],expected_cn=CLIENT_CN,now=now)
    need(len({server_spki,fresh_spki,v["old_client_spki"]})==3)
    material=parse_auth_material(material_raw,expected_sha=v["material_sha"],binding=binding,phase1=phase1,identity=identity,native_policy_sha=native_policy_sha,expires_at=until)
    need(material["db_ca_sha"]==v["server_ca_sha"] and material["client_issuer_dn"]=="/CN="+CLIENT_CN and set(material["roles"])==AUTH_ROLES)
    return AuthOnlyProjection(binding.digest,phase1.commitment,identity.digest,native_policy_sha,v["material_sha"],peer,v["peer_image_id"],tuple(sorted(v["initial_hashes"].items())),v["initial_ident_sha"],v["role_baseline_sha"],v["catalogue_sha"],_render_hba(peer),client_ca,client_crl,until)

def verify_restored_projection(projection,*,actual_config,actual_ident,actual_role_baseline_sha,actual_catalogue_sha,actual_password_count,actual_network_client_count,actual_fresh_peer_absent):
    """Pure comparison only; host must independently read all actual values."""
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False)
    need(type(actual_config) is dict and set(actual_config)==CONFIG_NAMES and all(type(v) is bytes for v in actual_config.values()))
    need({k:digest(v) for k,v in actual_config.items()}==dict(projection.initial_hashes))
    need(actual_ident==INITIAL_IDENT and digest(actual_ident)==projection.initial_ident_sha)
    need((actual_role_baseline_sha,actual_catalogue_sha)==(projection.role_baseline_sha,projection.catalogue_sha))
    need(type(actual_password_count) is int and actual_password_count==19 and type(actual_network_client_count) is int and actual_network_client_count==0 and actual_fresh_peer_absent is True)
    return True

def install_fresh_auth_only_host(*,work_fd,approval_fd,signature_fd,public_fd):
    # No actual material, peer, role, HBA or host change until independent
    # exact same-live host admission and restoration adapters are reviewed.
    gate()

def restore_fresh_auth_only_host(*,work_fd):
    # Independent reaped exact peer removal and actual readback remain HOLD.
    gate()
