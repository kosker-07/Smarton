"""Same-live continued host setup after separate explicit synthetic policy.

No authority is generated in this supervisor. External independent root
operator supplies the protected explicit policy and separate ephemeral keys.
Two separate actual signer processes and independent authorizer re-observe
the genuine fresh request/identities; only verified stopped relay plans
are started afterwards. No role/claim/provider/receipt/epoch here.
"""
from contextlib import ExitStack
from hashlib import sha1
from pathlib import Path
import json,os,re,stat,subprocess,sys,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_continued_diagnostic import begin,mark,remember_child,remember_setup_failure,consume_setup_diagnostic,current_stage
from tests.deploy.current115_product_test_continued_live_setup_diagnostic import reset_setup_live_host_observation,capture_setup_live_host_observation,consume_setup_live_host_observation,validate_setup_live_host_observation
from tests.deploy.current115_product_test_continued_authorizer import verify_external_policy
from tests.deploy.current115_product_test_business_entitlement import load_verified_entitlement
from tests.deploy.current115_product_test_continued_permit_issuer import read_prepared_key_policy,CUSTODY,PREPARED_FILES
from tests.deploy.current115_product_test_owner_current_signer import (
 AUTH_PURPOSE,_validate_actor_decision_scope,verify_actor_authorization,canonical,digest,need,_write_once
)
from tests.deploy.current115_product_test_live_owner_current_continuation import verify_owner_current_permission
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_continued_host import LiveContext,SignedFiles,PhasePki,catalogue_fingerprint
from tests.deploy.current115_product_test_continued_phase_host import verify_host_approval,verify_live_host,temporary_role_state
from tests.deploy.current115_product_test_continued_runtime_profile import INITIAL,pure_projection
from tests.deploy.current115_product_test_private_phase_relay import prepare_projection
from tests.deploy.current115_product_test_reviewer_native import observe_initial_identity
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,read_request
from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports,protected_read,mkdir,write,mount,cmd,LABEL as NATIVE_LABEL
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_SETUP_PINS=(
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","122916808a5e6d673e35bfbd80952b92b8e7e2e9"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","d38f20c9a9b15d362a94d5cba31e105f2e2e4c8f"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","fcb0612ef96c0ff052d85b9269bc10e921c0e7d9"),
    ("tests/deploy/current115_product_test_continued_host.py","ebfc1bf976a923aca097839bd96740cb94e3344c"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","85bec5712f8b5b7717ce3b4acb1446938515debc"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","a958cdfe957bc2e252b474ca6e5d97c48d43c372"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","1530b430aebca27ad3f39d77cdedf7eedefd5abf"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","648a762326602894fe6ac6e59fc2aa6b9faff570"),
    ("tests/deploy/current115_product_test_owner_current_bridge.py","9cfa5148828cb7314e9f93490e5e8e5442317041"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_owner_current_lock.py","2d69f523e7877de5c6a647ba5d754173b1c02235"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
    ("tests/deploy/current115_product_test_continued_live_setup_diagnostic.py","2fbf75d3044a3fec9524ce45464fee768474e827"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
    ("tests/deploy/current115_product_test_phase2_preliminary_parent.py","c4b1acd22a73d16dd44409da1675b7b04f3b25ff"),
    ("tests/deploy/current115_product_test_phase2_preliminary_observer.py","e77b700df5d48e870cefa1bf223e18a814a3f255"),
)
AUTHORIZER="tests/deploy/current115_product_test_continued_authorizer.py"
SIGNER="tests/deploy/current115_product_test_owner_current_signer.py"
ISSUER="tests/deploy/current115_product_test_continued_permit_issuer.py"
OLD_PUBLIC_SOURCE="tests/deploy/current115_product_test_old_public_custody.py"
OLD_PUBLIC_REVALIDATION_ENV="SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY"
REVIEWED_OLD_PUBLIC_SETUP_PINS=(
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
)
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
         and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_SETUP_PINS))
    need({ISSUER,AUTHORIZER,SIGNER}.issubset({p for p,_ in REVIEWED_SETUP_PINS}))
    for p,w in REVIEWED_SETUP_PINS:
        f=ROOT/p;need(f.is_file() and not f.is_symlink());raw=f.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==w)
def _require_old_public_mode(capture_old_public):
    need(type(capture_old_public) is bool)
    if not capture_old_public:
        # Ordinary strict29 and continued route remain unchanged; cannot
        # silently omit the evidence capture in the new dedicated mode.
        need(os.getenv(OLD_PUBLIC_REVALIDATION_ENV) is None and not REVIEWED_OLD_PUBLIC_SETUP_PINS)
        return False
    need(os.getenv(OLD_PUBLIC_REVALIDATION_ENV)=="yes" and type(REVIEWED_OLD_PUBLIC_SETUP_PINS) is tuple
        and len(REVIEWED_OLD_PUBLIC_SETUP_PINS)==1 and {p for p,_ in REVIEWED_OLD_PUBLIC_SETUP_PINS}=={OLD_PUBLIC_SOURCE})
    for p,w in REVIEWED_OLD_PUBLIC_SETUP_PINS:
        f=ROOT/p;need(f.is_file() and not f.is_symlink());raw=f.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==w)
    from tests.deploy.current115_product_test_old_public_custody import revalidation_gate
    revalidation_gate()
    return True

def _finish_setup_result(live,capture_old_public):
    need(type(live) is LiveContext and type(capture_old_public) is bool)
    if not capture_old_public:return live
    from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,OldPublicSetupResult,capture_old_public_revalidation
    old=capture_old_public_revalidation(live)
    need(type(old) is OldPublicCustodyObservation and old.execution_authorized is False and old.binding_sha==live.binding.digest
        and old.owner_permission_sha==live.owner.approval_sha and old.host_approval_sha==live.host.approval_sha)
    return OldPublicSetupResult(live,old)

def _custody():
    # Fixed root-only, externally provisioned explicit policy. Never create
    # this directory or generate its keys from the root customer supervisor.
    p=CUSTODY;a=p.lstat();need(p.resolve()==p and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and set(os.listdir(p))==PREPARED_FILES)
    return p
def _fd(stack,path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);stack.callback(os.close,fd);return fd
def _process(source,args,fds):
    need(source in (ISSUER,AUTHORIZER,SIGNER) and (source!=ISSUER or args[:2]==["--operation","issue"]) and all(type(x) is int and x>=3 for x in fds))
    env={"PATH":"/usr/bin:/bin","HOME":"/tmp","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),
      "GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes",
      "SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes","SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE":"1"}
    operation="issuer_issue" if source==ISSUER else "authorizer" if source==AUTHORIZER else "host_signer" if args[:2]==["--operation","host"] else "owner_signer"
    try:
        result=subprocess.run([sys.executable,"-B",str(ROOT/source),*args],pass_fds=tuple(sorted(set(fds))),capture_output=True,timeout=40,env=env)
    except Exception:
        remember_child(b"",operation);raise
    valid=result.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",result.stdout) is not None
    if not valid:remember_child(result.stderr,operation,invalid_terminal=result.returncode==0)
    need(valid);return result.stdout.decode("ascii").strip()
def _args(fields):
    result=[]
    for k,v in fields.items():result.extend(("--"+k.replace("_","-"),str(v)))
    return result
def _candidate(*,s,binding,scratch,runtime,customer_app,customer_pins,session_digest,native,reviewer_app,reviewer_state,reviewer_inode,reviewer_policy,
        reviewer_session_sha,reviewer_browser_witness,phase_pki,relay_image,relay_image_id,expires_at,policy,authorizer_pub,signer_pub,customer_pub):
    mark("candidate_live")
    b=binding.record();work=s.work;need(s.prefix==work.name and s.token==work.name.rsplit("-",1)[1] and runtime==s.prefix+"-runtime")
    need(read_request(runtime,binding,1) and type(phase_pki) is PhasePki and customer_app==s.prefix+"-customer" and reviewer_browser_witness==work/"reviewer-browser-witness.json")
    mark("candidate_apps")
    cu=s.owned("container",customer_app);rv=s.owned("container",s.prefix+"-reviewer")
    need(rv["Id"]==reviewer_app and reviewer_state==work/"reviewer-state"/"initial.sqlite" and cu["State"]["Running"] is True and rv["State"]["Running"] is True)
    mark("candidate_pins")
    need(tuple(customer_pins)==(b["native_approval_sha"],binding.digest,b["identity_approval_sha"],b["native_key_policy_sha"],b["product_identity_policy_sha"],b["scratch_identity_commitment_sha"],customer_pins[-1]))
    mark("candidate_native")
    n=native["resource"];ui=inspect_resource("network",native["ui_network"]);issuer=inspect_resource("container",n.prefix+"-issuer");image=inspect_resource("image",relay_image)
    need(ui is not None and issuer is not None and image is not None and ui["Labels"].get(NATIVE_LABEL)==n.token and issuer["Config"]["Labels"].get(NATIVE_LABEL)==n.token and image["Config"]["Labels"].get(NATIVE_LABEL)==n.token)
    need(relay_image==native["relay_image"] and relay_image_id==native["relay_image_id"]==image["Id"] and issuer["State"]["Running"] is True)
    mark("candidate_reviewer")
    observation=observe_initial_identity(reviewer_state,reviewer_policy,reviewer_session_sha,file_identity=reviewer_inode,now=int(time.time()))
    until=min(expires_at,b["expires_at"],observation.expires_at,policy["expires_at"]);need(int(time.time())+12<until)
    packet=protected_read(work/"customer-only-packet.json",8192)
    entitlement_raw=protected_read(work/"continued-entitlement.json",8192)
    entitlement=load_verified_entitlement(work=work,binding=binding,scratch=scratch,expected_sha=digest(entitlement_raw),expected_public_sha=digest(customer_pub),now=int(time.time()))
    value=dict(purpose=AUTH_PURPOSE,binding_sha=binding.digest,scratch_sha=b["scratch_identity_commitment_sha"],native_approval_sha=b["native_approval_sha"],
        identity_policy_sha=b["product_identity_policy_sha"],request_key=b["request_key"],actor_map=b["actors"],independent_authorizer_actor=policy["independent_authorizer_actor"],
        approval_public_sha=digest(authorizer_pub),signer_public_sha=digest(signer_pub),customer_only_packet_sha=digest(packet),customer_only_public_sha=digest(customer_pub),business_entitlement_sha=entitlement.sha,business_entitlement_until=entitlement.entitlement_until,
        customer_container_id=cu["Id"],customer_image_id=cu["Image"],customer_material_sha=customer_pins[-1],reviewer_container_id=rv["Id"],reviewer_image_id=rv["Image"],
        reviewer_state_dev=reviewer_inode[0],reviewer_state_ino=reviewer_inode[1],relay_image_id=relay_image_id,native_identity_token=n.token,native_ui_network_id=ui["Id"],
        native_issuer_container_id=issuer["Id"],native_issuer_image_id=issuer["Image"],reviewer_browser_witness_sha=digest(protected_read(reviewer_browser_witness,16384)),
        reviewer_session_sha=reviewer_session_sha,reviewer_nonce_sha=observation.nonce_sha,session_commitment_sha=digest(session_digest),expires_at=until,owner_cap_micro=50000,
        client_policy=phase_pki.client_policy,start_roles=sorted(START_ROLES),a01_roles=sorted(A01_ROLES),owner_current_only=True,
        provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    mark("candidate_validate")
    raw=canonical(value)
    return _validate_actor_decision_scope(raw=raw,expected_sha=digest(raw),expected_public_sha=digest(authorizer_pub),expected_signer_public_sha=digest(signer_pub),
       binding=binding,scratch=scratch,session_digest=session_digest,now=int(time.time()))
def independently_authorize_fresh_continuation(*,s,binding,scratch,runtime,customer_app,customer_pins,session_digest,native,reviewer_app,reviewer_state,
        reviewer_inode,reviewer_policy,reviewer_session_sha,reviewer_browser_witness,phase_pki,socket_dir,existing_browser_password,customer_operator_public_sha,
        expires_at,relay_image,relay_image_id,capture_old_public=False,evidence_only=False,evidence_intent_fd=None,evidence_intent_pin_fd=None,preliminary_only=False,preliminary_intent_fd=None,preliminary_intent_pin_fd=None):
    """Exact proposed integrated host call; protected external policy required.
    No fallback and no issuance by the customer/browser supervisor.
    """
    begin();reset_setup_live_host_observation();mark("setup_gate")
    try:
        gate();_require_old_public_mode(capture_old_public)
        from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
        require_evidence_mode(evidence_only)
        if evidence_only:
            need(capture_old_public is True and type(evidence_intent_fd) is int and type(evidence_intent_pin_fd) is int and evidence_intent_fd>=3 and evidence_intent_pin_fd>=3 and evidence_intent_fd!=evidence_intent_pin_fd)
        else:need(evidence_intent_fd is None and evidence_intent_pin_fd is None)
        from tests.deploy.current115_product_test_phase2_preliminary_parent import require_parent_mode
        require_parent_mode(preliminary_only)
        if preliminary_only:
            need(evidence_only is False and capture_old_public is True and type(preliminary_intent_fd) is int and type(preliminary_intent_pin_fd) is int and preliminary_intent_fd>=3 and preliminary_intent_pin_fd>=3 and preliminary_intent_fd!=preliminary_intent_pin_fd)
        else:need(preliminary_intent_fd is None and preliminary_intent_pin_fd is None)
        work=s.work;mark("setup_custody");custody=_custody()
    except Exception as exc:
        remember_setup_failure(exc);raise
    relays=[];lock_fd=None;complete=False;verified_policy=False;prepared=False;controller=None
    try:
        with ExitStack() as stack:
            mark("setup_prepared")
            instruction,kp=read_prepared_key_policy();prepared=True
            mark("setup_key_fds")
            f={k:_fd(stack,custody/k) for k in ("authorizer-private.key","authorizer-public.key","signer-private.key","signer-public.key","policy-public.key")}
            authorizer_pub=_read_fd(f["authorizer-public.key"],32);signer_pub=_read_fd(f["signer-public.key"],32);policy_pub=_read_fd(f["policy-public.key"],32)
            need((digest(authorizer_pub),digest(signer_pub),digest(policy_pub))==(kp["authorizer_public_sha"],kp["signer_public_sha"],kp["policy_public_sha"]))
            pol={"independent_authorizer_actor":instruction["operator_actor"],"expires_at":instruction["expires_at"]}
            mark("setup_customer_key")
            customer_path=work/"customer-only-public.key";customer_fd=_fd(stack,customer_path);customer_pub=_read_fd(customer_fd,32)
            need(digest(customer_pub)==customer_operator_public_sha)
            mark("setup_session_fd")
            _write_once(work/"owner-current-session.digest",session_digest);session_fd=_fd(stack,work/"owner-current-session.digest")
            mark("setup_candidate")
            candidate=_candidate(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=customer_app,customer_pins=customer_pins,session_digest=session_digest,native=native,
                reviewer_app=reviewer_app,reviewer_state=reviewer_state,reviewer_inode=reviewer_inode,reviewer_policy=reviewer_policy,reviewer_session_sha=reviewer_session_sha,
                reviewer_browser_witness=reviewer_browser_witness,phase_pki=phase_pki,relay_image=relay_image,relay_image_id=relay_image_id,expires_at=expires_at,policy=pol,
                authorizer_pub=authorizer_pub,signer_pub=signer_pub,customer_pub=customer_pub)
            mark("setup_candidate_fd")
            _write_once(work/"independent-owner-current-candidate.json",candidate.raw);candidate_fd=_fd(stack,work/"independent-owner-current-candidate.json")
            issuer_args=dict(operation="issue",work=work,candidate_fd=candidate_fd,expected_candidate_sha=candidate.sha,customer_public_fd=customer_fd,customer_session_fd=session_fd)
            mark("setup_issuer")
            policy_sha=_process(ISSUER,_args(issuer_args),[v for k,v in issuer_args.items() if k.endswith("_fd")])
            mark("setup_issued_key_policy")
            check_instruction,check_kp=read_prepared_key_policy(allow_issued=True)
            need(check_instruction==instruction and check_kp==kp)
            f["policy.json"]=_fd(stack,custody/"policy.json");f["policy.sig"]=_fd(stack,custody/"policy.sig")
            policy_raw=_read_fd(f["policy.json"],16384);policy_sig=_read_fd(f["policy.sig"],64)
            mark("setup_policy_verify")
            approved=verify_external_policy(raw=policy_raw,expected_sha=policy_sha,signature=policy_sig,public=policy_pub,expected_public_sha=kp["policy_public_sha"],
                candidate=candidate,binding=binding,now=int(time.time()));verified_policy=True
            _write_once(work/"independent-external-policy-used",policy_sha.encode("ascii"))
            authorization_args=dict(work=work,candidate_fd=candidate_fd,expected_candidate_sha=candidate.sha,policy_fd=f["policy.json"],policy_signature_fd=f["policy.sig"],policy_public_fd=f["policy-public.key"],
                expected_policy_sha=digest(policy_raw),authorizer_private_fd=f["authorizer-private.key"],authorizer_public_fd=f["authorizer-public.key"],expected_authorizer_public_sha=digest(authorizer_pub),
                expected_signer_public_sha=digest(signer_pub),customer_public_fd=customer_fd,customer_session_fd=session_fd)
            mark("setup_authorizer")
            decision_sha=_process(AUTHORIZER,_args(authorization_args),[v for k,v in authorization_args.items() if k.endswith("_fd")])
            mark("setup_decision_verify")
            decision_fd=_fd(stack,work/"independent-owner-current-decision.json");decision_sig_fd=_fd(stack,work/"independent-owner-current-decision.sig");actual_auth_pub_fd=_fd(stack,work/"independent-owner-current-authorizer-public.key")
            decision=_read_fd(decision_fd,16384);need(decision==candidate.raw and decision_sha==candidate.sha and _read_fd(actual_auth_pub_fd,32)==authorizer_pub)
            authorization=verify_actor_authorization(raw=decision,expected_sha=decision_sha,signature=_read_fd(decision_sig_fd,64),public=authorizer_pub,expected_public_sha=digest(authorizer_pub),
                expected_signer_public_sha=digest(signer_pub),binding=binding,scratch=scratch,session_digest=session_digest,now=int(time.time()))
            signer_args=dict(work=work,decision_fd=decision_fd,decision_signature_fd=decision_sig_fd,approval_public_fd=actual_auth_pub_fd,expected_decision_sha=authorization.sha,
                expected_approval_public_sha=digest(authorizer_pub),signer_private_fd=f["signer-private.key"],expected_signer_public_sha=digest(signer_pub),customer_public_fd=customer_fd,customer_session_fd=session_fd)
            mark("setup_owner_signer")
            owner_sha=_process(SIGNER,_args(dict(operation="owner",**signer_args)),[v for k,v in signer_args.items() if k.endswith("_fd")])
            mark("setup_owner_permission")
            owner=SignedFiles(work/"owner-current-approval.json",work/"owner-current-approval.sig",work/"owner-current-public.key",owner_sha,digest(signer_pub),approved["independent_authorizer_actor"])
            with owner.fds() as (o,sg,p):
                need(_read_fd(p,32)==signer_pub)
                permission=verify_owner_current_permission(raw=_read_fd(o,16384),expected_sha=owner_sha,signature=_read_fd(sg,64),public=signer_pub,
                    expected_public_sha=owner.public_sha,binding=binding,scratch=scratch,session_digest=session_digest,expected_authorizer=owner.authorizer,
                    expected_client_policy=phase_pki.client_policy,now=int(time.time()))
                for phase in ("START","A01"):
                    mark("setup_relay_projection")
                    k=phase.lower();projection=prepare_projection(phase=phase,token=s.token,binding=binding,scratch=scratch,client_policy=phase_pki.client_policy,
                       owner_approval_fd=o,owner_signature_fd=sg,owner_public_fd=p,expected_permission_sha=owner_sha,expected_public_sha=owner.public_sha,
                       expected_authorizer=owner.authorizer,session_digest=session_digest,now=int(time.time()))
                    mark("setup_relay_reserve")
                    directory=mkdir(work/(k+"-relay"),0o750,0,65534);write(directory/"projection.json",projection.raw,gid=65534,mode=0o440)
                    name=s.prefix+"-"+k+"-client";item=s.create(name,["--network",scratch["network_name"],"--ip",phase_pki.client_policy[k+"_client_ip"],"--cap-drop","ALL","--security-opt","no-new-privileges:true",
                       "--read-only","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY=yes",
                       "--mount",mount(directory,"/run/smarton-product-test-private-phase-relay"),relay_image,projection.sha],start=False)
                    relays.append(name);need(item["Image"]==relay_image_id and item["State"]["Running"] is False and item["State"]["Status"]=="created")
            mark("setup_phase_lock")
            lock=work/"phase.lock";_write_once(lock,("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+binding.digest+"\n"+s.token+"\n").encode("ascii"))
            lock_fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW)
            mark("setup_cert_fds")
            paths={"server_ca":phase_pki.directory/"server-ca.pem","customer_ca":work/"runtime"/"client-ca.pem","customer_crl":work/"runtime"/"client-crl.pem",
                "start_ca":phase_pki.directory/"start"/"ca.pem","start_crl":phase_pki.directory/"start"/"crl.pem",
                "a01_ca":phase_pki.directory/"a01"/"ca.pem","a01_crl":phase_pki.directory/"a01"/"crl.pem"}
            cert_fds={k+"_fd":_fd(stack,path) for k,path in paths.items()}
            host_args=dict(operation="host",**signer_args,**cert_fds)
            mark("setup_host_signer")
            host_sha=_process(SIGNER,_args(host_args),[v for k,v in host_args.items() if k.endswith("_fd")])
            mark("setup_host_verify")
            host=SignedFiles(work/"continued-host-approval.json",work/"continued-host-approval.sig",owner.public,host_sha,owner.public_sha,owner.authorizer)
            with host.fds() as (a,sg,p):
                approved_host=verify_host_approval(raw=_read_fd(a,16384),expected_sha=host_sha,signature=_read_fd(sg,64),public=_read_fd(p,32),expected_public_sha=host.public_sha,
                    binding=binding,scratch=scratch,expected_permission_sha=owner_sha,expected_authorizer=owner.authorizer,client_policy=phase_pki.client_policy,now=int(time.time()))
            mark("setup_catalogue")
            record=approved_host.record();baseline=temporary_role_state(runtime)
            need(digest(canonical(baseline))==record["role_baseline_sha"] and catalogue_fingerprint(runtime)==record["catalogue_sha"])
            need(int(time.time())<permission.expires_at and all(s.owned("container",name)["State"]["Running"] is False for name in relays))
            mark("setup_start_relays")
            for name in relays:
                item=s.owned("container",name);key="start" if name.endswith("-start-client") else "a01"
                need(item["Id"]==record["peers"][key]["container_id"] and item["Image"]==relay_image_id)
                cmd("docker","start",item["Id"])
            mark("setup_live_host")
            need(verify_live_host(approved_host,binding,scratch,work/"source.tar")==runtime)
            mark("setup_context")
            live=LiveContext(binding,scratch,work/"source.tar",runtime,record["peers"]["customer"]["container_id"],record["peers"]["customer"]["image_id"],tuple(customer_pins),session_digest,
                reviewer_app,s.owned("container",s.prefix+"-reviewer")["Image"],reviewer_state,reviewer_inode,reviewer_policy,reviewer_session_sha,phase_pki,owner,host,lock_fd,socket_dir,baseline,existing_browser_password,work)
            # New evidence-only path captures the exact verified public chain
            # before the old permission can expire and private custody finally runs.
            result=_finish_setup_result(live,capture_old_public)
            if evidence_only:
                from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import start_fresh_evidence_child,FreshEvidenceController
                from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import FreshEvidenceSetupResult
                from tests.deploy.current115_product_test_old_public_custody import OldPublicSetupResult
                need(type(result) is OldPublicSetupResult)
                work_fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:controller=start_fresh_evidence_child(work_fd=work_fd,intent_fd=evidence_intent_fd,intent_pin_fd=evidence_intent_pin_fd)
                finally:os.close(work_fd)
                need(type(controller) is FreshEvidenceController)
                result=FreshEvidenceSetupResult(result,controller)
            elif preliminary_only:
                from tests.deploy.current115_product_test_phase2_preliminary_observer import start_preliminary_child,PreliminaryObserverController
                from tests.deploy.current115_product_test_phase2_preliminary_parent import PreliminarySetupResult
                from tests.deploy.current115_product_test_old_public_custody import OldPublicSetupResult
                need(type(result) is OldPublicSetupResult)
                work_fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:controller=start_preliminary_child(work_fd=work_fd,intent_fd=preliminary_intent_fd,intent_pin_fd=preliminary_intent_pin_fd)
                finally:os.close(work_fd)
                need(type(controller) is PreliminaryObserverController)
                result=PreliminarySetupResult(result,controller)
            complete=True;return result
    except Exception as exc:
        remember_setup_failure(exc)
        if current_stage()=="setup_live_host":
            try:capture_setup_live_host_observation(s,approved_host.record()["peers"],permission.expires_at)
            except Exception:pass # diagnostic only; original refusal unchanged
        raise
    finally:
        # No role activation here. Outer exact scratch cleanup is mandatory.
        errors=[]
        if prepared:
            # Ephemeral authorizer/signer private custody consumed once. Do
            # not mask required relay/lock cleanup if key retirement fails.
            for name in ("policy-private.key","authorizer-private.key","signer-private.key"):
                try:
                    p=custody/name
                    if name=="policy-private.key" and not os.path.lexists(p):continue
                    a=p.lstat()
                    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
                    p.unlink();need(not p.exists())
                except BaseException:errors.append("private-custody")
        if errors:complete=False
        if not complete:
            if controller is not None:
                try:
                    if preliminary_only:
                        from tests.deploy.current115_product_test_phase2_preliminary_observer import retire_preliminary_child
                        retire_preliminary_child(controller)
                    else:
                        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import retire_fresh_evidence_child
                        retire_fresh_evidence_child(controller)
                except BaseException:errors.append("evidence-child")
            if lock_fd is not None:
                try:os.close(lock_fd)
                except BaseException:errors.append("lock")
            for name in reversed(relays):
                try:
                    item=s.owned("container",name)
                    if item["State"]["Running"] is True:cmd("docker","stop",item["Id"])
                    need(s.owned("container",name)["State"]["Running"] is False)
                except BaseException:errors.append("relay")
        if errors:
            mark("setup_cleanup");exc=RuntimeError("independent authorizer setup retirement HOLD");remember_setup_failure(exc);raise exc from None
