"""Dormant sealed resident-to-signer hash-only transport.

Exact resident stage5 actual scope only; Linux memfd is immutable and
inherited from exact root parent, not a generic signer request/file. The
signer still lacks full independent fresh customer PG/reviewer SQLite and
resident event replay-proof acquisition; custody issuance remains HOLD.
"""
import fcntl,json,os,re,stat,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,need,parse
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_final_history as resident
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody
from tests.deploy import current115_product_test_post_start_a01_final_observer as final

NAME="smarton-final-resident-proof-v1"
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_RESIDENT_SEALED_SCOPE_PROOF_V1"
SEALS=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
FIELDS=frozenset(("purpose","resident_pid","resident_ticks","root_pid","root_ticks","work_dev","work_ino","intent_sha","recipe_sha","scope_sha","common","old_public","preliminary_public_sha","preliminary_spki_sha","reviewer_until","customer_until","source_policy_until","source_policy_signed_sha","source_policy_public_sha","host_scope_sha","host_public_sha","customer_id","customer_image","native_token","native"))
COMMON=frozenset(("binding_sha","scratch_sha","phase1_commitment","original_deadline_us","a01_job","generation","owner_actor","reviewer_actor","operator_actor","independent_authorizer_actor","phase1_permit_sha","retirement_sha","fresh_identity_sha","fresh_customer_session_sha","source_policy_sha"))
NATIVE=frozenset(("approval_sha","operator_policy_sha","native_key_policy_sha","issuer_id","issuer_image_id","reviewer_id","reviewer_image_id","db_id","db_network_id","ui_network_id","identity_volume","reviewer_scope_sha","identity_instruction_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha"))

def gate():
    profile.gate()

def _hex(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None

def _scope_sha(v):
    return digest(canonical(dict(common=v["common"],old_public=v["old_public"],preliminary_public_sha=v["preliminary_public_sha"],preliminary_spki_sha=v["preliminary_spki_sha"],reviewer_until=v["reviewer_until"],customer_until=v["customer_until"],source_policy_until=v["source_policy_until"],intent_sha=v["intent_sha"],recipe_sha=v["recipe_sha"])))

def _proof_metadata(raw,origin,intent,now):
    """Pure exact proof shape; never independently acquired scope authority."""
    need(type(raw) is bytes and 0<len(raw)<=16384)
    v=parse(raw,digest(raw),FIELDS)
    need(v["purpose"]==PURPOSE and type(origin) is profile.FinalOrigin and type(intent) is custody.FinalIntent and origin.execution_authorized is intent.execution_authorized is False)
    need((v["resident_pid"],v["resident_ticks"],v["root_pid"],v["root_ticks"],v["work_dev"],v["work_ino"],v["intent_sha"],v["recipe_sha"])==(origin.pid,origin.ticks,origin.parent_pid,origin.parent_ticks,origin.work.dev,origin.work.ino,intent.sha,intent.recipe_sha))
    common=v["common"];n=v["native"];need(type(common) is type(n) is dict and set(common)==COMMON and set(n)==NATIVE)
    need(type(common["generation"]) is int and common["generation"]==0 and common["independent_authorizer_actor"]==custody.OPERATOR)
    need(all(_hex(common[k]) for k in ("binding_sha","scratch_sha","phase1_commitment","phase1_permit_sha","retirement_sha","fresh_identity_sha","fresh_customer_session_sha","source_policy_sha")))
    need(all(type(common[k]) is str and bool(common[k]) for k in ("a01_job","owner_actor","reviewer_actor","operator_actor")))
    need(all(_hex(v[k]) for k in ("scope_sha","preliminary_public_sha","preliminary_spki_sha","source_policy_signed_sha","source_policy_public_sha","host_scope_sha","host_public_sha","customer_id")))
    need(v["host_public_sha"]==intent.fresh_auth_host_public_sha and v["source_policy_public_sha"]==intent.fresh_source_policy_public_sha and len({v["host_public_sha"],v["source_policy_public_sha"],v["preliminary_public_sha"]})==3)
    need(type(v["old_public"]) is list and len(v["old_public"])==3 and all(type(x) is list and len(x)==3 and type(x[0]) is str and _hex(x[1]) and _hex(x[2]) for x in v["old_public"]))
    need(tuple(x[0] for x in v["old_public"])==("policy","authorizer","signer") and len({x[1] for x in v["old_public"]})==len({x[2] for x in v["old_public"]})==3)
    need(all(v["preliminary_public_sha"]!=x[1] and v["preliminary_spki_sha"]!=x[2] and v["host_public_sha"]!=x[1] and v["source_policy_public_sha"]!=x[1] for x in v["old_public"]))
    need(type(v["native_token"]) is str and re.fullmatch(r"[a-f0-9]{12}",v["native_token"]) is not None and type(v["customer_image"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["customer_image"]) is not None)
    need(all(_hex(n[k]) for k in NATIVE-{"issuer_image_id","reviewer_image_id","identity_volume"}) and all(type(n[k]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",n[k]) is not None for k in ("issuer_image_id","reviewer_image_id")))
    need(n["identity_volume"]=="smarton-product-native-"+v["native_token"]+"-identity")
    until=(v["reviewer_until"],v["customer_until"],v["source_policy_until"],intent.expires_at)
    need(type(now) is int and type(common["original_deadline_us"]) is int and all(type(x) is int and now<x for x in until) and now*1000000<common["original_deadline_us"] and v["source_policy_until"]<=min(v["reviewer_until"],v["customer_until"],intent.expires_at,common["original_deadline_us"]//1000000))
    need(v["scope_sha"]==_scope_sha(v));return v

def _resident_bytes(work_fd,intent_fd,intent_pin_fd):
    gate()
    scope=resident.observe_actual_resident_scope(work_fd,intent_fd,intent_pin_fd)
    origin=resident.require_final_history_origin(5,work_fd=work_fd)
    context=resident.retained_live_context(origin);policy=resident._source_policy;current=resident._expanded_current
    need(scope==resident._final_scope and type(scope) is custody.FinalObservedScope and scope.execution_authorized is False and type(current) is final._ExpandedCurrent and current.execution_authorized is False and policy is not None and policy.execution_authorized is False)
    need(policy.policy_sha==scope.source_policy_sha and policy.expires_at==scope.source_policy_until and current.phase1==scope.phase1)
    issuer=context.transport.issuer;t=context.transport
    n=dict(approval_sha=issuer.approval.digest,operator_policy_sha=issuer.operator_policy_sha,native_key_policy_sha=issuer.native_key_policy_sha,issuer_id=issuer.issuer_id,issuer_image_id=issuer.issuer_image_id,reviewer_id=t.app_id,reviewer_image_id=t.app_image_id,db_id=issuer.db_id,db_network_id=issuer.db_network_id,ui_network_id=issuer.ui_network_id,identity_volume=issuer.identity_volume,reviewer_scope_sha=t.scope_sha,identity_instruction_sha=t.identity_instruction_sha,reviewer_ui_ca_sha=issuer.reviewer_ui_ca_sha,reviewer_ui_cert_sha=issuer.reviewer_ui_cert_sha)
    raw=canonical(dict(purpose=PURPOSE,resident_pid=origin.pid,resident_ticks=origin.ticks,root_pid=origin.parent_pid,root_ticks=origin.parent_ticks,work_dev=origin.work.dev,work_ino=origin.work.ino,intent_sha=scope.intent.sha,recipe_sha=scope.intent.recipe_sha,scope_sha=custody._scope_sha(scope),common=custody._scope_record(scope),old_public=[list(x) for x in scope.old.fingerprints],preliminary_public_sha=scope.preliminary_public_sha,preliminary_spki_sha=scope.preliminary_spki_sha,reviewer_until=scope.reviewer_until,customer_until=scope.customer_until,source_policy_until=scope.source_policy_until,source_policy_signed_sha=policy.signed_sha,source_policy_public_sha=policy.public_sha,host_scope_sha=context.host_scope_sha,host_public_sha=context.host_public_sha,customer_id=current.customer_id,customer_image=current.customer_image,native_token=context.native_token,native=n))
    need(_proof_metadata(raw,origin,scope.intent,int(time.time()))["scope_sha"]==custody._scope_sha(scope))
    need(resident.require_final_history_origin(5,work_fd=work_fd)==origin and resident.retained_live_context(origin)==context and resident._final_scope==scope and resident._source_policy==policy)
    return raw

def _sealed_identity(fd,parent_pid=None):
    gate();a=os.fstat(fd)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,0) and 0<a.st_size<=16384)
    need(os.readlink("/proc/self/fd/"+str(fd))=="/memfd:"+NAME+" (deleted)" and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==SEALS)
    if parent_pid is not None:
        remote=Path("/proc")/str(parent_pid)/"fd"/str(fd)
        need(os.readlink(remote)=="/memfd:"+NAME+" (deleted)" and profile._remote_flags(remote)&os.O_ACCMODE==os.O_RDONLY)
        b=remote.stat();need((a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_uid,a.st_gid,a.st_nlink)==(b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_uid,b.st_gid,b.st_nlink))
    return (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_uid,a.st_gid,a.st_nlink,a.st_mtime_ns,a.st_ctime_ns)

def create_resident_scope_proof_fd(work_fd,intent_fd,intent_pin_fd):
    """Fixed resident actual observation, no supplied bytes/scope/file path."""
    gate();raw=_resident_bytes(work_fd,intent_fd,intent_pin_fd)
    fd=os.memfd_create(NAME,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);readfd=None
    try:
        need(os.write(fd,raw)==len(raw));os.fchmod(fd,0o400)
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,SEALS);need(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==SEALS)
        readfd=os.open("/proc/self/fd/"+str(fd),os.O_RDONLY|os.O_CLOEXEC)
        ident=_sealed_identity(readfd);need(os.pread(readfd,16385,0)==raw and _sealed_identity(readfd)==ident)
    except Exception:
        if readfd is not None:os.close(readfd)
        raise
    finally:os.close(fd)
    return readfd

def read_signer_scope_proof(fd,origin,intent):
    """Actual inherited exact resident sealed FD, not arbitrary proof bytes."""
    gate();need(os.getppid()==origin.pid)
    ident=_sealed_identity(fd,parent_pid=origin.pid);raw=os.pread(fd,16385,0)
    need(len(raw)==ident[3] and _sealed_identity(fd,parent_pid=origin.pid)==ident)
    proof=_proof_metadata(raw,origin,intent,int(time.time()))
    need(os.pread(fd,16385,0)==raw and _sealed_identity(fd,parent_pid=origin.pid)==ident)
    return proof

def _root_fixed(work_fd,name,limit):
    from tests.deploy.current115_product_test_post_start_a01_final_source_policy import NAMES
    gate();need(name in NAMES)
    def ident(x):return (x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    st=os.stat(name,dir_fd=work_fd,follow_symlinks=False)
    need(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_nlink)==(0,0,0o400,1) and 0<st.st_size<=limit)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
    try:
        need(ident(os.fstat(fd))==ident(st));raw=os.pread(fd,limit+1,0)
        need(len(raw)==st.st_size and ident(os.fstat(fd))==ident(st)==ident(os.stat(name,dir_fd=work_fd,follow_symlinks=False)))
        return raw
    finally:os.close(fd)

def _reobserve_signed_source_policy(work_fd,v,intent):
    from tests.deploy import current115_product_test_post_start_a01_final_source_policy as source
    gate();raw,sig,public=tuple(_root_fixed(work_fd,n,l) for n,l in zip(source.NAMES,(8192,64,32)))
    need(len(sig)==64 and len(public)==32 and (digest(raw),digest(public))==(v["source_policy_signed_sha"],intent.fresh_source_policy_public_sha))
    Ed25519PublicKey.from_public_bytes(public).verify(sig,source.DOMAIN+raw)
    value=parse(raw,digest(raw),source.FIELDS);common=v["common"]
    need((value["purpose"],value["binding_sha"],value["phase1_commitment"],value["job_id"],value["policy_sha"],value["expires_at"])==(source.PURPOSE,common["binding_sha"],common["phase1_commitment"],common["a01_job"],common["source_policy_sha"],v["source_policy_until"]))
    need(value["fixture_only"] is True and value["execution_authorized"] is value["provider_authorized"] is value["production_authorized"] is False and int(time.time())<value["expires_at"])
    need(tuple(_root_fixed(work_fd,n,l) for n,l in zip(source.NAMES,(8192,64,32)))==(raw,sig,public))
    # Full normalized plan and historical separation were independently
    # acquired by resident; this signer checks actual immutable signed
    # bytes, not a replacement by caller hash. Full typed reobservation
    # remains the separate issuer scope gate.

def _reobserve_installed_host(origin,intent,v,sc,runtime):
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import verify_app_scope
    from tests.deploy.current115_product_test_continued_phase_host import _read_config_frames
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    gate();app=origin.work.path/"fresh-customer-app";fd=host._protected_dir(app,0,65534,0o750)
    try:
        before=host._directory_identity(fd,app,0,65534,0o750)
        manifest=host._stable_material_file(fd,"app-material.json",16384,0,65534,0o440)
        names=("auth-scope.json","auth-scope.sig","auth-scope-public.key")
        signed=tuple(host._stable_material_file(fd,n,l,0,65534,0o440) for n,l in zip(names,(16384,64,32)))
        scope,_=verify_app_scope(*signed,expected_scope_sha=v["host_scope_sha"],expected_public_sha=intent.fresh_auth_host_public_sha,manifest_raw=manifest,now=int(time.time()))
        need(host._directory_identity(fd,app,0,65534,0o750)==before)
    finally:os.close(fd)
    common=v["common"];n=v["native"]
    need((scope["binding_sha"],scope["phase1_commitment"],scope["fresh_identity_sha"],scope["native_policy_sha"],scope["peer_ip"],scope["peer_image_id"])==(common["binding_sha"],common["phase1_commitment"],n["approval_sha"],n["native_key_policy_sha"],sc["customer_business_ip"],v["customer_image"]))
    cfg=_read_config_frames(sc["target_container_id"],"peer")
    need(cfg["pg_hba.conf"]==host._render_hba(scope["peer_ip"]) and cfg["pg_ident.conf"]==host.INITIAL_IDENT and digest(cfg["client-ca.pem"])==scope["client_ca_sha"] and digest(cfg["client-crl.pem"])==scope["client_crl_sha"])
    need(history.catalogue_fingerprint(runtime)==scope["catalogue_sha"] and digest(canonical(history.temporary_role_state(runtime)))==scope["role_baseline_sha"])
    roles=",".join("'"+r+"'" for r in sorted(host.AUTH_ROLES))
    rq="SELECT count(*) FROM pg_authid WHERE rolname IN ("+roles+") AND rolcanlogin AND rolpassword IS NOT NULL AND has_database_privilege(oid,'smarton','CONNECT') AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=pg_authid.oid OR m.roleid=pg_authid.oid)"
    nq="SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL AND (usename NOT IN ("+roles+") OR client_addr<>"+history.literal(scope["peer_ip"])+"::inet)"
    need(history.read_only(runtime,rq)=="4" and history.read_only(runtime,nq)=="0" and _read_config_frames(sc["target_container_id"],"peer")==cfg)

def reobserve_signer_backend(origin,intent,proof_fd):
    """Independent fixed original source/phase/native actual reobservation.

    Full independent reviewer SQLite and fresh customer challenge/session
    witness material cannot yet be bound in signer; this comparison does not
    release the signer-side scope gate or confer custody authority.
    """
    gate();v=read_signer_scope_proof(proof_fd,origin,intent);common=v["common"];n=v["native"];work_fd=origin.fds[2]
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
    from tests.deploy import current115_product_test_post_start_a01_native_observer as native
    from tests.deploy.current115_product_test_native_scratch import owned,no_ports,exact_network,protected_read
    from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
    from internal.runtime.current115_product_test_native_identity import parse_approval,ISSUER
    from urllib.parse import urlsplit
    work=history._resolve_work(work_fd);need((work.path,*work.inode)==(origin.work.path,origin.work.dev,origin.work.ino))
    raw=history._read_fixed(work,"binding.json");b=history._canonical_record(raw)
    sc=history._canonical_record(history._read_fixed(work,"scratch.json"))
    need(digest(raw)==common["binding_sha"] and history.sha_scratch(sc)==common["scratch_sha"]==b["scratch_identity_commitment_sha"])
    token=work.path.name.rsplit("-",1)[1];runtime=work.path.name+"-runtime";customer=work.path.name+"-post-start-customer"
    need(history.verify_runtime_live(sc,token,customer_container=customer) is True and history._business_containers(token)=={runtime,customer} and history.verify_original_source_by_id(sc) is True and history._hash_file(work.path/"source.tar")==sc["source_archive_sha"])
    expected=PhaseOne(common["phase1_commitment"],common["binding_sha"],common["a01_job"],common["original_deadline_us"])
    need(history._phase1(runtime,b,common["binding_sha"],expected)==expected)
    peer=history._business_item("container",customer,token);no_ports(peer)
    need((peer["Id"],peer["Image"],peer["State"]["Running"])==(v["customer_id"],v["customer_image"],True))
    _reobserve_installed_host(origin,intent,v,sc,runtime)
    _reobserve_signed_source_policy(work_fd,v,intent)
    fresh=v["native_token"];prefix="smarton-product-native-"+fresh;root=Path("/tmp")/prefix
    a=protected_read(root/"approved-precursor.json",16384);approval=parse_approval(a,expected_sha=n["approval_sha"],now=int(time.time()));ar=approval.record()
    policy,p=read_policy(root/"operator-policy.json",n["operator_policy_sha"])
    from tests.deploy import current115_product_test_phase2_dual_topology_observer as dual
    need(dual._label_inventory(fresh)==dual._expected_resources(fresh,dual.LIVE))
    need(p==root and policy["token"]==fresh and (policy["db_network_id"],policy["ui_network_id"],policy["volume"])==(n["db_network_id"],n["ui_network_id"],n["identity_volume"]))
    need((ar["tenant"],ar["actors"])==(b["tenant"],b["actors"]) and db_observation(policy)==ar["identity_db_cluster"])
    for name,ident,image in ((prefix+"-issuer",n["issuer_id"],n["issuer_image_id"]),(prefix+"-reviewer",n["reviewer_id"],n["reviewer_image_id"])):
        item=owned("container",name,fresh);no_ports(item);need((item["Id"],item["Image"],item["State"]["Running"])==(ident,image,True))
    need(owned("container",prefix+"-db",fresh)["Id"]==n["db_id"])
    from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import fixed_native_slots
    slot=fixed_native_slots(ar["db_cidr"],ar["ui_cidr"])
    exact_network(policy["db_network"],n["db_network_id"],fresh,ar["db_cidr"],{prefix+"-db":ar["db_ip"],prefix+"-issuer":ar["issuer_db_ip"]})
    exact_network(policy["ui_network"],n["ui_network_id"],fresh,ar["ui_cidr"],{prefix+"-issuer":ar["issuer_ui_ip"],prefix+"-reviewer":slot["reviewer_ip"],customer:ar["app_ui_ip"]})
    ca=protected_read(root/"pki/issuer/ca.pem");leaf=protected_read(root/"pki/issuer/server.pem")
    need((digest(ca),digest(leaf))==(ar["issuer_ca_sha"],ar["issuer_cert_sha"]))
    native._tls_leaf(ar["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,leaf)
    approved=protected_read(root/"approved-public-keys.json",16384)
    native.exact_approved_jwks(approval,approved,issuer_doc(policy,root,"/protocol/openid-connect/certs"),n["native_key_policy_sha"])
    from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import verify_child_metadata,MOUNTS
    from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
    material=native._material(root/"phase2-reviewer",MOUNTS)
    reviewer=verify_child_metadata(material,expected_identity_public_sha=v["preliminary_public_sha"],expected_identity_instruction_sha=n["identity_instruction_sha"],now=int(time.time()))
    need(reviewer.scope_sha==n["reviewer_scope_sha"] and reviewer.execution_authorized is False and (digest(material["ui-ca.pem"]),digest(material["ui-cert.pem"]))==(n["reviewer_ui_ca_sha"],n["reviewer_ui_cert_sha"]))
    native._tls_leaf(slot["reviewer_ip"],urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"]);del material
    need(history.verify_runtime_live(sc,token,customer_container=customer) is True and history.verify_original_source_by_id(sc) is True and history._phase1(runtime,b,common["binding_sha"],expected)==expected)
    _reobserve_signed_source_policy(work_fd,v,intent)
    need(dual._label_inventory(fresh)==dual._expected_resources(fresh,dual.LIVE) and read_signer_scope_proof(proof_fd,origin,intent)==v)
    return None
