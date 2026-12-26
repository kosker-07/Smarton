"""Dormant historical public-only live issuer readback, not identity or authority.

The old realm, password files, TLS private keys, OTP, session and browser plan
are deliberately not read. Public TLS possession is not old file equality.
No current MFA or old credential reuse, issuance, mutation or provider route.
"""
from dataclasses import dataclass
from pathlib import Path
import os,stat,time
from urllib.parse import urlsplit
from cryptography import x509
from internal.runtime.current115_product_test_native_identity import (
    NativePrecursorApproval,PRECURSOR_PURPOSE,ISSUER,parse_approval,need,digest)
from tests.deploy.current115_product_test_native_scratch import protected_read,check_cert,owned,no_ports
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
from tests.deploy import current115_product_test_post_start_a01_native_observer as native

REVIEWED_OLD_NATIVE_LIVE_PUBLIC_PINS=()

@dataclass(frozen=True,slots=True,repr=False)
class OldNativeLivePublicObservation:
    approval_sha:str
    dual_policy_sha:str
    public_map_sha:str
    public_spki:tuple
    work_inode:tuple
    resources:tuple
    issuer_id:str
    issuer_image_id:str
    ui_network_id:str
    identity_db_cluster:str
    issuer_ca_sha:str
    issuer_cert_sha:str
    policy_read_sha:str
    old_secret_material_equality_proved:bool=False
    execution_authorized:bool=False

def gate():
    # Separate evidence-only gate; stronger old secret equality stays HOLD.
    from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import gate as evidence_gate
    evidence_gate()

def require_old_secret_material_equality():
    """No public-only observation can satisfy this stronger gate."""
    need(False)

def _public_projection(approval):
    """Reconstruct exactly the NONSECRET projection from approved public fields.

    This is only an expected projection comparison; the original
    issuer_projection also checks the raw realm and is not called here.
    """
    need(type(approval) is NativePrecursorApproval and digest(approval.raw)==approval.digest)
    a=approval.record()
    return ("\n".join((PRECURSOR_PURPOSE,approval.digest,a["identity_db_cluster"],a["realm_sha"],a["db_ca_sha"],
        a["issuer_cert_sha"],a["issuer_ca_sha"],str(a["expires_at"]),"test-only"))+"\n").encode("ascii")

def _public_issuer_cert(ca,leaf,approval,now):
    a=approval.record();host=urlsplit(ISSUER).hostname
    need(type(now) is int and now<a["expires_at"] and digest(ca)==a["issuer_ca_sha"] and digest(leaf)==a["issuer_cert_sha"])
    check_cert(ca,leaf,[host])
    cert=x509.load_pem_x509_certificate(leaf);chain=x509.load_pem_x509_certificate(ca)
    sans=list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    need(len(sans)==1 and type(sans[0]) is x509.DNSName and sans[0].value==host)
    need(cert.not_valid_after_utc.timestamp()>=a["expires_at"] and chain.not_valid_after_utc.timestamp()>=a["expires_at"])

def _public_live_keys(policy,root,approval,approved,history,ca,leaf):
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import _set_child_hold_checkpoint
    a=approval.record();host=urlsplit(ISSUER).hostname;need(digest(approved)==history.public_map_sha)
    _set_child_hold_checkpoint(47)
    _public_issuer_cert(ca,leaf,approval,int(time.time()))
    native._tls_leaf(a["issuer_ui_ip"],host,ca,leaf)
    _set_child_hold_checkpoint(48)
    doc=issuer_doc(policy,root,"/.well-known/openid-configuration")
    need((doc["issuer"],doc["authorization_endpoint"],doc["token_endpoint"],doc["jwks_uri"])==
        (ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
    _set_child_hold_checkpoint(49)
    _,spki=native.exact_approved_jwks(approval,approved,issuer_doc(policy,root,"/protocol/openid-connect/certs"),history.dual_policy_sha)
    need(spki==history.public_spki)
    _set_child_hold_checkpoint(50)
    native._tls_leaf(a["issuer_ui_ip"],host,ca,leaf)
    return spki

def observe_old_native_live(work_fd,history,*,_final=False):
    """Fixed independent child read-only public live observation before retirement.

    The caller must retain its own independently verified PublicHistory and
    genuine phase1 START observation. This reader derives all resource
    identifiers from that history and actual root-protected sources, never
    supplied hashes or generic dicts. No old credential equality is inferred.
    """
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin,_set_child_hold_checkpoint
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(1,work_fd=work_fd)
    else:
        need(_final is False);gate();require_fresh_evidence_child_origin(stages=(1,),work_fd=work_fd)
    need(os.geteuid()==0)
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as release
    need(type(history) is PublicHistory and history.execution_authorized is False and type(history.native_public) is NativePublicHistory
        and history.native_public.execution_authorized is False)
    old=history.native_public;work=release._resolve_work(work_fd);b,sc,h,actor=release._verified_scope(work,history)
    root,inode,resources=release._old_native(work,b,actor,h,history)
    _set_child_hold_checkpoint(40)
    token,ui_id,issuer_id,issuer_image=history.native_locator;prefix="smarton-product-native-"+token
    deadline=min(history.original_binding_expiry,b["expires_at"],actor["expires_at"],h["expires_at"])
    need(history.capture_time<=int(time.time())<deadline and root==Path("/tmp")/prefix and inode==old.work_inode)
    def current_root():
        a=root.lstat();need(root.resolve()==root and stat.S_ISDIR(a.st_mode) and
            (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*old.work_inode))
    current_root()
    policy_path=root/"operator-policy.json";approval_path=root/"approved-precursor.json";map_path=root/"approved-public-keys.json"
    _set_child_hold_checkpoint(41)
    policy_raw=protected_read(policy_path,16384);policy_read_sha=digest(policy_raw)
    # This self-observed policy hash is only stable readback, not signed
    # authority; all important policy fields cross-link actual signed facts.
    policy,p=read_policy(policy_path,policy_read_sha);need(p==root and policy["token"]==token and policy["ui_network_id"]==ui_id and policy["issuer_image_id"]==issuer_image)
    _set_child_hold_checkpoint(42)
    raw=protected_read(approval_path,16384);need(digest(raw)==old.approval_sha==b["identity_approval_sha"])
    approval=parse_approval(raw,expected_sha=old.approval_sha,now=int(time.time()));a=approval.record()
    need(old.dual_policy_sha==b["native_key_policy_sha"] and (a["tenant"],a["actors"],a["customer_external_sub"],a["reviewer_external_sub"])==
        (b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need(all(policy[k]==a[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
    approved=protected_read(map_path,16384);need(digest(approved)==old.public_map_sha)
    # Public cert/CA and strictly public projection only. No old credential
    # files, realm, private key or their digest of read content.
    _set_child_hold_checkpoint(43)
    ca=protected_read(root/"pki/issuer/ca.pem");leaf=protected_read(root/"pki/issuer/server.pem")
    dbca=protected_read(root/"pki/db/ca.pem");uica=protected_read(root/"pki/ui/ca.pem");uileaf=protected_read(root/"pki/ui/server.pem")
    need((digest(dbca),digest(uica),digest(uileaf))==(a["db_ca_sha"],a["ui_ca_sha"],a["ui_cert_sha"]))
    projection=_public_projection(approval)
    def public_mounted():
        need(native._read_fixed_group_file(root/"issuer/projection.txt",0,16384)==projection and
            native._read_fixed_group_file(root/"issuer/issuer-ca.pem",0,65536)==ca and
            native._read_fixed_group_file(root/"issuer/issuer-tls-cert.pem",0,65536)==leaf and
            native._read_fixed_group_file(root/"issuer/identity-db-ca.pem",0,65536)==dbca)
    def config():
        item=owned("container",prefix+"-issuer",token);no_ports(item)
        need((item["Id"],item["Image"],item["State"]["Running"])==(issuer_id,issuer_image,True))
        from tests.deploy.current115_product_test_phase2_fresh_issuer_native_adapter import _verify_db_issuer_config
        return _verify_db_issuer_config(policy,root,token,item,approval,projection,_final=_final)
    _set_child_hold_checkpoint(44)
    public_mounted();_set_child_hold_checkpoint(45)
    first_config=config();_set_child_hold_checkpoint(46)
    need(db_observation(policy)==a["identity_db_cluster"])
    spki=_public_live_keys(policy,root,approval,approved,old,ca,leaf)
    _set_child_hold_checkpoint(51)
    public_mounted();_set_child_hold_checkpoint(52)
    need(config()==first_config);_set_child_hold_checkpoint(53)
    need(db_observation(policy)==a["identity_db_cluster"])
    _set_child_hold_checkpoint(54)
    need(protected_read(policy_path,16384)==policy_raw and read_policy(policy_path,policy_read_sha)==(policy,root) and
        protected_read(approval_path,16384)==raw and protected_read(map_path,16384)==approved and
        protected_read(root/"pki/issuer/ca.pem")==ca and protected_read(root/"pki/issuer/server.pem")==leaf and
        protected_read(root/"pki/db/ca.pem")==dbca and protected_read(root/"pki/ui/ca.pem")==uica and protected_read(root/"pki/ui/server.pem")==uileaf)
    _set_child_hold_checkpoint(55)
    after=release._resolve_work(work_fd);nb,nsc,nh,na=release._verified_scope(after,history)
    need(after==work and (nb,nsc,nh,na)==(b,sc,h,actor))
    _set_child_hold_checkpoint(56)
    need(release._old_native(after,nb,na,nh,history)==(root,inode,resources))
    _set_child_hold_checkpoint(57)
    current_root();need(int(time.time())<min(deadline,a["expires_at"]))
    _set_child_hold_checkpoint(58)
    return OldNativeLivePublicObservation(approval.digest,old.dual_policy_sha,old.public_map_sha,spki,inode,resources,issuer_id,issuer_image,
        ui_id,a["identity_db_cluster"],a["issuer_ca_sha"],a["issuer_cert_sha"],policy_read_sha)
