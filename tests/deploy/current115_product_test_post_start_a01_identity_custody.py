"""Dormant independent synthetic identity-only custody contract.

No key creation, signature generation, writes, deletion or actual issuer/app
observation. Pure metadata checks are not actual issuance or evidence. The
fixed intent FD and future independently protected custody are unavailable
until a separately reviewed actual same-live retired/current and fresh
issuer/stopped-app evidence route exists. Final post-auth A01 authority is
a different contract; preliminary identity alone proves no consent/owner,
funding, source, role, claim or provider authorization.
"""
from dataclasses import dataclass
from pathlib import Path
import json,re
from ipaddress import IPv4Address,IPv4Network
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_live_owner_current_continuation import need,canonical,digest,hexn,pairs
from tests.deploy.current115_product_test_old_public_custody import require_new_public_disjoint
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as native

CUSTODY=Path("/run/smarton-current115-product-test-post-start-a01-identity-only")
INTENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_ROOT_INTENT_V1"
KEY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_KEY_POLICY_V1"
PREPARE_BURN_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_PREPARE_ATTEMPT_V1"
INSTRUCTION_BURN_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_INSTRUCTION_ATTEMPT_V1"
SCOPE_BURN_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_SCOPE_ATTEMPT_V1"
COMPLETE_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_PUBLICATIONS_COMPLETE_V1"
OPERATOR="synthetic-independent-post-start-identity-fixture-authorizer"
FALSE_FLAGS=("reviewer_consent","product_owner_authenticated","request_resubmission","execution_authorized",
    "start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")
INTENT_FIELDS=frozenset(("purpose","action","reviewed_recipe_sha","independent_authorizer_actor","tenant","expires_at","fixture_only","identity_only",*FALSE_FLAGS))
KEY_FIELDS=frozenset(("purpose","intent_sha","reviewed_recipe_sha","scope_commitment_sha","old_public_inventory_sha","public_sha","public_spki_sha","expires_at"))
SCOPE_REFERENCE_FIELDS=("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha",
    "original_deadline_us","a01_job","generation","tenant","actor_map","reviewer_actor","external_sub",
    "fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha","issuer","audience")
PREPARED=frozenset(("intent.json","key-policy.json","policy-key.pin","identity-public.key","identity-private.key"))
INSTRUCTION_ISSUED=PREPARED|{"identity-instruction.json","identity-instruction.sig","instruction-attempt-once"}
SCOPE_SEALED=(INSTRUCTION_ISSUED-{"identity-private.key"})|{"scope.json","scope.sig","scope-attempt-once","complete.pin"}

@dataclass(frozen=True,slots=True,repr=False)
class IntentMetadata:
    intent_sha:str
    recipe_sha:str
    expires_at:int
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class InventoryMetadata:
    stage:str
    intent_sha:str
    recipe_sha:str
    scope_commitment_sha:str
    public_sha:str
    public_spki_sha:str
    instruction_sha:str|None
    instruction_signature_sha:str|None
    scope_sha:str|None
    scope_signature_sha:str|None
    execution_authorized:bool=False

def operational_gate():
    # No actual issuer/current retirement provenance, protected independent
    # intent/receipt path, key custody or stopped-app observer has been reviewed.
    need(False)

def _record(raw,expected_sha,fields):
    need(type(raw) is bytes and 0<len(raw)<=8192 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==fields and canonical(v)==raw)
    return v

def _identity_only(v):
    need(v["fixture_only"] is True and v["identity_only"] is True and all(v[k] is False for k in FALSE_FLAGS))

def validate_intent(raw,*,expected_intent_sha,expected_recipe_sha,now):
    """Pure comparison; expected pins must eventually come from reviewed intent FD."""
    v=_record(raw,expected_intent_sha,INTENT_FIELDS)
    need((v["purpose"],v["action"],v["tenant"],v["independent_authorizer_actor"])==
         (INTENT_PURPOSE,native.INSTRUCTION_ACTION,"product-test-tenant",OPERATOR))
    need(hexn(expected_recipe_sha,64) and v["reviewed_recipe_sha"]==expected_recipe_sha
         and type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+900)
    _identity_only(v)
    return IntentMetadata(expected_intent_sha,expected_recipe_sha,v["expires_at"])

def intent_from_fd(fd,*,expected_intent_sha,expected_recipe_sha,now):
    # Future exact independently launcher-owned root0400 FD only. Current HOLD
    # occurs before _read_fd; no actual file or credential access.
    operational_gate()
    return validate_intent(_read_fd(fd,8192),expected_intent_sha=expected_intent_sha,expected_recipe_sha=expected_recipe_sha,now=now)

def require_unattempted(*,names,prepare_marker):
    """Pure initial state check, not a grant to create/reissue custody."""
    need(type(names) is frozenset and not names and prepare_marker is None)

def _key_policy(raw,pin,*,intent,expected_scope_sha,old,public,now):
    need(type(intent) is IntentMetadata and intent.execution_authorized is False and type(now) is int and now<intent.expires_at)
    need(type(pin) is bytes and re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    v=_record(raw,pin[:-1].decode("ascii"),KEY_FIELDS)
    pub,spki=require_new_public_disjoint(old,public)
    need(hexn(expected_scope_sha,64) and (v["purpose"],v["intent_sha"],v["reviewed_recipe_sha"],v["scope_commitment_sha"])==
         (KEY_PURPOSE,intent.intent_sha,intent.recipe_sha,expected_scope_sha))
    need((v["public_sha"],v["public_spki_sha"])==(pub,spki) and v["old_public_inventory_sha"]==digest(canonical(old.fingerprints)))
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=min(now+120,intent.expires_at))
    return pub,spki,v["expires_at"]

def scope_reference_sha(record):
    """Pure exact shared metadata reference, not measured actual ownership."""
    need(type(record) is dict and all(k in record for k in SCOPE_REFERENCE_FIELDS))
    return digest(canonical({k:record[k] for k in SCOPE_REFERENCE_FIELDS}))

def _instruction(raw,*,intent,expected_scope_sha,public_sha,key_until,now):
    v=_record(raw,digest(raw),native.INSTRUCTION_FIELDS)
    need((v["purpose"],v["action"],v["public_sha"],v["tenant"],v["independent_authorizer_actor"],v["issuer"],v["audience"])==
         (native.INSTRUCTION_PURPOSE,native.INSTRUCTION_ACTION,public_sha,"product-test-tenant",OPERATOR,native.ISSUER,native.AUDIENCE))
    _identity_only(v)
    need(scope_reference_sha(v)==expected_scope_sha and type(v["generation"]) is int and v["generation"]==0
         and type(v["original_deadline_us"]) is int and type(v["expires_at"]) is int and
         now<v["expires_at"]<=min(key_until,intent.expires_at,now+120) and v["expires_at"]*1000000<=v["original_deadline_us"])
    need(type(v["actor_map"]) is dict and v["reviewer_actor"]==v["actor_map"].get("metadata_reviewer_actor") and OPERATOR not in v["actor_map"].values())
    need(all(hexn(v[k],64) for k in ("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha",
         "fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha")))
    return v

def _scope(raw,*,instruction,instruction_sha,public_sha,now):
    v=_record(raw,digest(raw),native.FIELDS)
    need((v["purpose"],v["identity_instruction_sha"],v["public_sha"],v["independent_authorizer_actor"])==
         (native.PURPOSE,instruction_sha,public_sha,OPERATOR))
    _identity_only(v)
    need(all(v[k]==instruction[k] for k in SCOPE_REFERENCE_FIELDS)
         and type(v["generation"]) is int and v["generation"]==0 and type(v["original_deadline_us"]) is int)
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=min(now+120,instruction["expires_at"]) and v["expires_at"]*1000000<=v["original_deadline_us"])
    need(all(hexn(v[k],64) for k in ("ui_network_id","reviewer_app_id","reviewer_ui_ca_sha","reviewer_ui_cert_sha"))
         and type(v["reviewer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["reviewer_image_id"]) is not None)
    net=IPv4Network(v["ui_cidr"],strict=True);ip=IPv4Address(v["reviewer_ip"])
    need(str(net)==v["ui_cidr"] and str(ip)==v["reviewer_ip"] and ip in net and ip not in (net.network_address,net.broadcast_address,net.network_address+1))
    return v

def _burn(purpose,*,intent,scope_sha,**extra):
    return canonical(dict(purpose=purpose,intent_sha=intent.intent_sha,reviewed_recipe_sha=intent.recipe_sha,scope_commitment_sha=scope_sha,**extra))

def validate_inventory(*,names,intent,prepare_marker,key_policy_raw,key_pin,public,old,expected_scope_sha,now,
        instruction_raw=None,instruction_signature=None,instruction_marker=None,scope_raw=None,scope_signature=None,scope_marker=None,complete_pin=None):
    """Exact pure inventory lifecycle comparison only, no signature proof.

    File names, marker/publication bytes and expected scope here are comparison
    inputs. The real protected observer must independently measure actual files,
    old/current scope, issuer and stopped app and use native.verify_child_metadata.
    No caller can turn this metadata into permission to issue or start.
    """
    need(type(names) is frozenset and names in (PREPARED,INSTRUCTION_ISSUED,SCOPE_SEALED))
    pub,spki,key_until=_key_policy(key_policy_raw,key_pin,intent=intent,expected_scope_sha=expected_scope_sha,old=old,public=public,now=now)
    need(prepare_marker==_burn(PREPARE_BURN_PURPOSE,intent=intent,scope_sha=expected_scope_sha))
    inst_sha=None;inst_sig_sha=None;scope_sha=None;scope_sig_sha=None
    stage="PREPARED"
    if names==PREPARED:
        need(all(x is None for x in (instruction_raw,instruction_signature,instruction_marker,scope_raw,scope_signature,scope_marker,complete_pin)))
    else:
        need(type(instruction_raw) is bytes and type(instruction_signature) is bytes and len(instruction_signature)==64)
        inst_sha=digest(instruction_raw);inst_sig_sha=digest(instruction_signature)
        ins=_instruction(instruction_raw,intent=intent,expected_scope_sha=expected_scope_sha,public_sha=pub,key_until=key_until,now=now)
        need(instruction_marker==_burn(INSTRUCTION_BURN_PURPOSE,intent=intent,scope_sha=expected_scope_sha,identity_instruction_sha=inst_sha,public_sha=pub))
        stage="INSTRUCTION_ISSUED"
        if names==INSTRUCTION_ISSUED:
            need(all(x is None for x in (scope_raw,scope_signature,scope_marker,complete_pin)))
        else:
            need(type(scope_raw) is bytes and type(scope_signature) is bytes and len(scope_signature)==64)
            scope_sha=digest(scope_raw);scope_sig_sha=digest(scope_signature)
            _scope(scope_raw,instruction=ins,instruction_sha=inst_sha,public_sha=pub,now=now)
            need(scope_marker==_burn(SCOPE_BURN_PURPOSE,intent=intent,scope_sha=expected_scope_sha,identity_instruction_sha=inst_sha,reviewer_scope_sha=scope_sha,public_sha=pub))
            need(complete_pin==_burn(COMPLETE_PURPOSE,intent=intent,scope_sha=expected_scope_sha,identity_instruction_sha=inst_sha,
                 identity_instruction_signature_sha=inst_sig_sha,reviewer_scope_sha=scope_sha,reviewer_scope_signature_sha=scope_sig_sha,public_sha=pub))
            stage="SCOPE_SEALED"
    return InventoryMetadata(stage,intent.intent_sha,intent.recipe_sha,expected_scope_sha,pub,spki,inst_sha,inst_sig_sha,scope_sha,scope_sig_sha)

def _stage_metadata(v):
    need(type(v) is InventoryMetadata and v.execution_authorized is False)
    need(all(hexn(x,64) for x in (v.intent_sha,v.recipe_sha,v.scope_commitment_sha,v.public_sha,v.public_spki_sha)))
    sigs=(v.instruction_sha,v.instruction_signature_sha,v.scope_sha,v.scope_signature_sha)
    if v.stage=="PREPARED":need(all(x is None for x in sigs))
    elif v.stage=="INSTRUCTION_ISSUED":need(all(hexn(x,64) for x in sigs[:2]) and all(x is None for x in sigs[2:]))
    elif v.stage=="SCOPE_SEALED":need(all(hexn(x,64) for x in sigs) and v.scope_sha!=v.instruction_sha)
    else:need(False)

def validate_transition(before,after):
    """Pure adjacent non-authorizing comparison; no replay, skip or rollback."""
    _stage_metadata(before);_stage_metadata(after)
    same=("intent_sha","recipe_sha","scope_commitment_sha","public_sha","public_spki_sha")
    need(all(getattr(before,k)==getattr(after,k) for k in same))
    need((before.stage,after.stage) in (("PREPARED","INSTRUCTION_ISSUED"),("INSTRUCTION_ISSUED","SCOPE_SEALED")))
    if before.stage=="INSTRUCTION_ISSUED":
        need((before.instruction_sha,before.instruction_signature_sha)==(after.instruction_sha,after.instruction_signature_sha))
    return after
