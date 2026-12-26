"""Fresh same-live product-test continued supervisor recipe, source HOLD.

Exact successful customer-only fixture is never modified or replayed. Compile
only independently reviewed private sibling source: final continued images,
root-only socket mount, and a single continuation BEFORE same actual session
digest is erased. Separate independent signer and exact owner/current panel
are mandatory; no generated approval, receipt reuse or fallback.
"""
from dataclasses import asdict
from hashlib import sha1
from pathlib import Path
import json,os,pwd,re,select,shutil,sqlite3,stat,subprocess,sys,time
from internal.runtime.current115_product_test_native_identity import canonical,digest,need
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,observe_initial_identity
from tests.deploy.current115_product_test_continued_host import prepare_phase_pki,private_write,LiveContext,ProductTestContinuedHost,reset_owner_host_diagnostic
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL
from tests.deploy.current115_product_test_short_socket_path import short_socket_path
from tests.deploy.current115_product_test_operator_prestage import prepare_operator_stage,retire_operator_stage
from tests.deploy.current115_product_test_owner_current_bridge import prepare_owner_current_code
from tests.deploy.current115_product_test_continued_entitlement_policy import apply_continued_customer_policy
from tests.deploy.current115_product_test_continued_runtime_profile import START_CN
from tests.deploy.current115_product_test_native_scratch import cmd,mkdir,write,mount,protected_read,check_cert,inspect_resource,no_ports,wait
from tests.deploy.current115_native_reviewer_e2e_host import preauth_network_stability,terminate_browser_group
from cryptography.hazmat.primitives.serialization import load_der_public_key
import base64
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_CONTINUED_SUPERVISOR_PINS=(
    ("tests/deploy/current115_product_test_continued_signer_setup.py","e4b1c34e91fed6dfab15a0577214674d49c2315e"),
    ("tests/deploy/current115_product_test_continued_permit_issuer.py","075fec1bbb2cb9f40a5d0b2c3e899eaa89a86b78"),
    ("tests/deploy/current115_product_test_continued_authorizer.py","aca9e3d10dd9018d782e0369a677664ef658df28"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","99314d06f9644fc5edda8dfc41df4de7e7fac309"),
    ("tests/deploy/current115_product_test_owner_current_lock.py","2d69f523e7877de5c6a647ba5d754173b1c02235"),
    ("tests/deploy/current115_product_test_live_owner_current_continuation.py","eca88067a4be635a3ced35226f4b9c0cb79d3bd1"),
    ("tests/deploy/current115_product_test_owner_current_panel.py","c113515ccc1e93cfde1d999242a624987bf06a12"),
    ("tests/deploy/current115_product_test_continued_host.py","9373ec6e85bfb895444ab4a9e8a656176b2aae29"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","cb918c4210dd6fa6313e3e48b5f8353107be8b84"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","a95609770cf6d77ecc95a20636382dc14ec76919"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("tests/deploy/current115_product_test_reviewer_initial_browser_child.py","055d329b5335d73c15a5ad5230cf9718244780b9"),
    ("tests/deploy/current115_product_test_reviewer_native_browser.py","69034ef14549f5e02378948cf7bf361d38afc43d"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_owner_current_bridge.py","067265cf8d4700a569fad3406c4e9ca772b07e90"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_business_scratch_supervisor.py","1ec83200a3611ec2d75c78cbc35bebe1c32bac09"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_canonical_session_witness.py","824e10e0cecaab1a16917dfd2cddea3414fe9663"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
    ("deploy/smarton/customer-current115-product-test-native-idp/entry.sh","30d3d94669efa8d5113868dece43534480ecd62a"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("deploy/smarton/customer-current115-product-test-continued-runtime/phase-profile.json","c905c1a743ba1d81c3a57202690266444116471f"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("deploy/smarton/customer-current115-product-test-continued-runtime/Dockerfile","92b7be68e84500b1643ed68a2b51c9dc4820edf7"),
    ("deploy/smarton/customer-current115-product-test-continued-customer/Dockerfile","d5a88da464eb0e326e7842184b8cc956921d439e"),
    ("deploy/smarton/customer-current115-product-test-reviewer-native/Dockerfile","17fdd7cf326f562733116c636e3193e76d3d6a50"),
    ("deploy/smarton/customer-current115-product-test-reviewer-native/entry.py","da8a3521e1e055a89e19fe9afec2082c75907273"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/Dockerfile","b1770decb1684ea6ba49b6efe83c8daefe424193"),
    ("deploy/smarton/customer-current115-product-canonical-test/Dockerfile","f1a5cab5a20f87fa8dd7b26217a3621a52d61e7b"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile","0f679153c3215109d83b3ab1652ea4c1efabe675"),
    ("tests/deploy/current115_product_test_continued_customer_operator.py","c33ca816034f9219167d02a0cb4832e2208ccf73"),
    ("tests/deploy/current115_product_test_business_operator.py","0aa2e4a87f83c2b17266a58270b8413ec3be9b26"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
    ("tests/deploy/current115_product_test_original_source.py","8bb148f6914c4308109650b341ee0b06dd726ccb"),
    ("tests/deploy/current115_product_test_continued_live_setup_diagnostic.py","2fbf75d3044a3fec9524ce45464fee768474e827"),
    ("tests/deploy/current115_product_test_owner_current_diagnostic.py","faf754f695f07d7d441f554a3d799d0c6db48b7e"),
    ("tests/deploy/current115_product_test_short_socket_path.py","50092e5da23932b5349b5de46e1dad619741e5dc"),
    ("tests/deploy/current115_product_test_operator_prestage.py","bfce4863c06c5ba0a956becc5bcf5b526cb4f90b"),
    ("tests/deploy/current115_product_test_peer_root_operator.py","192592a6c2d679b149c7a029b253caefc367191e"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
    ("tests/deploy/current115_product_test_continued_entitlement_policy.py","b64e57154c38f403fc47538af1cf24953011b701"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
    ("tests/deploy/current115_product_test_post_start_a01.py","94344301abc0b722661c4369bab986f86023989a"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","639daec6df9a2b85b541afb8e68fe26e3d78dd6d"),
    ("tests/deploy/current115_product_test_old_public_custody.py","b12b846deb33fabc18ede9da4b705cd41314d9b9"),
    ("tests/deploy/current115_product_test_phase2_preliminary_parent.py","ab6fee61a6b21f298988300ce382a01d13320ca3"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","d1a330c54c1e3586c2677ee2d856f9fe74130633"),
    ("tests/deploy/current115_product_test_phase2_preliminary_observer.py","ab68224c330faf87c54de2da472f802b46b7fff7"),
    ("tests/deploy/current115_product_test_phase2_preliminary_installer.py","cae58db42fb2c5c6225832f6e04fab3da4b96d15"),
    ("tests/deploy/current115_product_test_phase2_native_identity_only_run.py","dda967b3cb684f88fa7ff51d2e77a6d54861c52f"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_resources.py","13cde599c93ec54251032cc370f308d3ba8c3896"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_startup.py","924e06f2fa2eb7ee640c8eb2bcd81ca791f4d099"),
    ("tests/deploy/current115_product_test_phase2_strict40_native_observation.py","5b0b9097dd95a139f9d3bfd3ef6638d6ecb92783"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_startup.py","911cecce68a969e5784643dfb30c7c638ad5bef4"),
    ("tests/deploy/current115_product_test_phase2_preliminary_child_observers.py","a3d1c17f2bb14c0ca2394b2e22173c943bcf3ca5"),
    ("tests/deploy/current115_product_test_phase2_preliminary_child_custody.py","f7a0e9d68edbf961b55b4b11e46cc4ac6979a323"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_provenance.py","f67a67b193ad907d8022653e166c5fc3b8df2365"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_lock.py","297909f4fc9c9aaa1dc43dfa2b6070f95241d13d"),
    ("tests/deploy/current115_product_test_post_start_a01_identity_custody_operations.py","0f7ef299bde24660f332d3495318c56f70c8d27b"),
    ("tests/deploy/current115_product_test_phase2_strict40_container_profile.py","dc816740162deca34a1fa1dbd0de7438dd3c2385"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py","a79c108579ec9ec88a5c34c86dfc6ab8f7cf0342"),
)
CUSTOMER_SOURCE="tests/deploy/current115_product_test_business_scratch_supervisor.py"
CUSTOMER_BLOB="1ec83200a3611ec2d75c78cbc35bebe1c32bac09"
IDENTITY_SOURCE="tests/deploy/current115_product_test_business_identity_only.py"
IDENTITY_BLOB="0399ed9bf964633fa6ffa182828d41ef6cc34742"
REVIEWER_CHILD="tests/deploy/current115_product_test_reviewer_initial_browser_child.py"
REVIEWER_EVENT=b"PRODUCT_TEST_REVIEWER_INITIAL_READY "
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_CONTINUED_SUPERVISOR_PINS))
    for path,want in REVIEWED_CONTINUED_SUPERVISOR_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def exact(path,want):
    raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want);return raw.decode("utf-8")
def swap(s,old,new):
    need(s.count(old)==1);return s.replace(old,new,1)
def compile_continued_sources(identity_preliminary=False,evidence_only=False):
    need(type(identity_preliminary) is bool and type(evidence_only) is bool and not (identity_preliminary and evidence_only))
    identity=exact(IDENTITY_SOURCE,IDENTITY_BLOB)
    old='stage="identity_customer_image";app_image=s.prefix+"-app:review";app_image_id=s.build(app_image,"deploy/smarton/customer-current115-product-canonical-test/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+reader)'
    new='stage="identity_customer_image";base_app=s.prefix+"-app-base:review";s.build(base_app,"deploy/smarton/customer-current115-product-canonical-test/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+reader)\n        app_image=s.prefix+"-app:review";app_image_id=s.build(app_image,"deploy/smarton/customer-current115-product-test-continued-customer/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_CANONICAL_CUSTOMER_BASE="+base_app)\n        reviewer_image=s.prefix+"-reviewer-app:review";reviewer_image_id=s.build(reviewer_image,"deploy/smarton/customer-current115-product-test-reviewer-native/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+reader)\n        relay_image=s.prefix+"-phase-relay:review";relay_image_id=s.build(relay_image,"deploy/smarton/customer-current115-product-test-private-phase-relay/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+reader)'
    identity=swap(identity,old,new)
    # Independent native operator still sees and approves the FINAL customer
    # app image; never repin the previous retired precursor identity.
    identity=swap(identity,'app_image=app_image,app_image_id=app_image_id,expires_at=until)','app_image=app_image,app_image_id=app_image_id,reviewer_image=reviewer_image,reviewer_image_id=reviewer_image_id,relay_image=relay_image,relay_image_id=relay_image_id,expires_at=until)')
    customer=exact(CUSTOMER_SOURCE,CUSTOMER_BLOB)
    customer=swap(customer,"cmd(\"docker\",\"network\",\"create\",\"--internal\",\"--subnet\",str(netn),\"--label\",BUSINESS_LABEL+\"=\"+s.token,net)","cmd(\"docker\",\"network\",\"create\",\"--internal\",\"--subnet\",str(netn),\"--gateway\",str(netn.network_address+1),\"--label\",BUSINESS_LABEL+\"=\"+s.token,net)")
    customer=swap(customer,'self.browser_last_line=b""','self.browser_last_line=b"";self.operator_stage=None;self.prepared_owner_current_code=None')
    customer=swap(customer,'        for created,path in ((self.browser_created,self.browser_dir),(True,self.work)):', '        if self.operator_stage is not None:\n            try:need(retire_operator_stage(self.operator_stage) is True)\n            except Exception:failed=True\n        for created,path in ((self.browser_created,self.browser_dir),(True,self.work)):')
    customer=swap(customer,'        s.stage="runtime_image"','        s.operator_stage=prepare_operator_stage(s.work,start_peer_ip=str(netn.network_address+13),db_ip=db_ip,private_cidr=str(netn),issuer_dn="/CN="+START_CN)\n        s.prepared_owner_current_code=prepare_owner_current_code()\n        check("actual_private_root_operator_prestaged_before_native_clock",True)\n        s.stage="runtime_image"')
    customer=swap(customer,'tests/deploy/current115_product_test_business_operator.py','tests/deploy/current115_product_test_continued_customer_operator.py')
    customer=swap(customer,'SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_PREP_POLICY_V1','SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_CUSTOMER_ONLY_PREP_POLICY_V1')
    customer=swap(customer,'image=s.prefix+"-runtime:review";image_id=s.build(image,"deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile",ROOT/"deploy/smarton/customer-current115-product-test-business-runtime")','base_image=s.prefix+"-runtime-base:review";s.build(base_image,"deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile",ROOT/"deploy/smarton/customer-current115-product-test-business-runtime")\n        image,image_id=build_continued_runtime(s,base_image)')
    customer=swap(customer,'        fd=os.open(privpath,os.O_RDONLY|os.O_NOFOLLOW)','        policy["business_entitlement_until"]=int(time.time())+600\n        fd=os.open(privpath,os.O_RDONLY|os.O_NOFOLLOW)')
    customer=swap(customer,'        need(apply_customer_only_policy(policy_db,binding=binding,scratch=scratch,packet_raw=packet_raw,packet_signature=packet_signature,public=pub,expected_public_sha=pubsha,diagnostic=lambda v:setattr(s,"stage",v)))','        entitlement_raw=protected_read(s.work/"continued-entitlement.json",8192);entitlement_signature=protected_read(s.work/"continued-entitlement.sig",64)\n        need(apply_continued_customer_policy(policy_db,binding=binding,scratch=scratch,packet_raw=packet_raw,packet_signature=packet_signature,entitlement_raw=entitlement_raw,entitlement_signature=entitlement_signature,public=pub,expected_public_sha=pubsha,diagnostic=lambda v:setattr(s,"stage",v)))')
    customer=swap(customer,'        check("actual_independent_signed_customer_only_business_binding",True)','        write(s.work/"customer-only-public.key",pub)\n        need(protected_read(s.work/"customer-only-public.key",32)==pub and digest(pub)==pubsha)\n        check("actual_independent_signed_customer_only_business_binding",True)')
    customer=swap(customer,'runtime=s.prefix+"-runtime"\n        ri=s.create','runtime=s.prefix+"-runtime"\n        socket_dir=short_socket_path(s.work);socket_parent=mkdir(socket_dir.parent,0o700,0,0);socket_dir=mkdir(socket_dir,0o700,70,70)\n        ri=s.create')
    customer=swap(customer,'"--mount",mount(runtime_dir,"/run/smarton-product-test-business-runtime"),image],start=False)','"--mount",mount(runtime_dir,"/run/smarton-product-test-business-runtime"),"--mount",mount(socket_dir,"/var/run/postgresql",False),image],start=False)')
    customer=swap(customer,'        # Customer-only positive ends here. No owner/START/claim or reuse in\n        # another scratch; session digest never logged or exported.','        # Fresh exact same-live continuation requires separate independent owner scope.\n        # Session digest remains private in this root process, never reused across scratch.')
    customer=swap(customer,'        del session_digest\n        s.stage="original_integrity"','        continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=pubsha,until=until,check=check)\n        del session_digest\n        s.stage="original_integrity"')
    if identity_preliminary:
        customer=swap(customer,'self.work=mkdir(root/self.prefix);','self.work=mkdir(root/self.prefix);register_preliminary_work(self.work);')
        customer=swap(customer,'self.prepared_owner_current_code=None','self.prepared_owner_current_code=None;self.prepared_identity_images=None;self.preliminary_native_prep_attempted=False;self.preliminary_controller=None;self.identity_intent_fds=(preliminary_intent_fd,preliminary_intent_pin_fd)')
        customer=swap(customer,'        s.prepared_owner_current_code=prepare_owner_current_code()','        s.prepared_owner_current_code=prepare_owner_current_code()\n        s.preliminary_native_prep_attempted=True\n        s.prepared_identity_images=prepare_identity_images_before_clock(s.work)\n        check("actual_phase2_identity_images_prestaged_before_old_clock",True)')
        customer=swap(customer,'    def cleanup(self):\n        failed=False','    def cleanup(self):\n        if self.preliminary_controller is not None:retire_preliminary_child(self.preliminary_controller)\n        need(verify_preliminary_child_absent(self.work) is True)\n        need(verify_preliminary_custody_absent(self.work) is True)\n        need(self.prepared_identity_images is not None or self.preliminary_native_prep_attempted is False)\n        if self.prepared_identity_images is not None:\n            need(self.preliminary_native_prep_attempted is True)\n            need(retire_prepared_identity_images(self.prepared_identity_images,work=self.work) is True)\n        failed=False')
        # Any failed exact cleanup preserves the registered work/root. Do
        # not let the original best-effort directory loop erase provenance.
        customer=swap(customer,'        for created,path in ((self.browser_created,self.browser_dir),(True,self.work)):\n            if created:', '        need(not failed)\n        for created,path in ((self.browser_created,self.browser_dir),(True,self.work)):\n            need(not failed)\n            if created:')
    if evidence_only:
        customer=swap(customer,'self.work=mkdir(root/self.prefix);','self.work=mkdir(root/self.prefix);register_fresh_evidence_work(self.work);')
        customer=swap(customer,'self.prepared_owner_current_code=None','self.prepared_owner_current_code=None;self.prepared_evidence_images=None;self.fresh_evidence_controller=None;self.evidence_intent_fds=(evidence_intent_fd,evidence_intent_pin_fd)')
        customer=swap(customer,'        s.prepared_owner_current_code=prepare_owner_current_code()','        s.prepared_owner_current_code=prepare_owner_current_code()\n        s.prepared_evidence_images=prepare_evidence_images_before_clock()\n        check("actual_phase2_evidence_images_prestaged_before_old_clock",True)')
        customer=swap(customer,'    def cleanup(self):\n        failed=False','    def cleanup(self):\n        if self.fresh_evidence_controller is not None:retire_fresh_evidence_child(self.fresh_evidence_controller)\n        need(verify_fresh_evidence_child_absent(self.work) is True)\n        failed=False')
        customer=swap(customer,'        if self.operator_stage is not None:', '        if self.prepared_evidence_images is not None:\n            try:retire_evidence_images(self.prepared_evidence_images)\n            except Exception:failed=True\n        if self.operator_stage is not None:')
    return identity,customer
def build_continued_runtime(s,base_image):
    gate();image=s.prefix+"-continued-runtime:review";s.reserve("image",image)
    cmd("docker","build","-q","--pull=false","--label",BUSINESS_LABEL+"="+s.token,"--label","smarton.product-test.continued-runtime=customer-only-initial-v1","--build-arg","SMARTON_PRODUCT_TEST_CUSTOMER_RUNTIME_BASE="+base_image,"-f",str(ROOT/"deploy/smarton/customer-current115-product-test-continued-runtime/Dockerfile"),"-t",image,str(ROOT),timeout=300)
    return image,s.owned("image",image)["Id"]
def _reviewer_keys(native):
    raw=protected_read(native["keys_path"],16384);kv=json.loads(raw.decode("ascii"));need(type(kv) is dict and raw==canonical(kv) and 1<=len(kv)<=4)
    keys={}
    for kid,v in kv.items():
        der=base64.b64decode(v,validate=True);need(base64.b64encode(der).decode("ascii")==v);keys[kid]=load_der_public_key(der)
    return keys
def _live_browser_witness(s,process,plan,plan_sha,uid,session_sha,binding):
    need(process.poll() is None and re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
    proc=Path("/proc")/str(process.pid);statline=(proc/"stat").read_text();ticks=int(statline.rsplit(")",1)[1].split()[19]);status=(proc/"status").read_text().splitlines();uids=[x for x in status if x.startswith("Uid:")];need(len(uids)==1 and all(int(x)==uid for x in uids[0].split()[1:]))
    event=REVIEWER_EVENT+session_sha.encode("ascii")+b"\n"
    v=dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_LIVE_REVIEWER_BROWSER_WITNESS_V1",binding_sha=binding.digest,reviewer_session_sha=session_sha,browser_pid=process.pid,browser_uid=uid,browser_start_ticks=ticks,browser_source_sha=digest((ROOT/REVIEWER_CHILD).read_bytes()),browser_plan_path=str(plan),browser_plan_sha=plan_sha,event_sha=digest(event),observed_at=int(time.time()))
    path=s.work/"reviewer-browser-witness.json";private_write(path,canonical(v));return path
def _start_reviewer(s,binding,native,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,until):
    gate();v=binding.record();dir=mkdir(s.work/"reviewer",0o750,0,65534);state=mkdir(s.work/"reviewer-state",0o700,65534,65534)
    for name,raw in (("native-approval.txt",approved_native),("binding.json",braw),("identity-approval.json",protected_read(native["approval_path"],16384)),("keys.json",protected_read(native["keys_path"],16384)),("issuer-ca.pem",native["issuer_ca"].read_bytes()),("issuer-cert.pem",native["issuer_cert"].read_bytes()),("reviewer-client-secret",native["reviewer_secret"].encode("ascii")),("ui-ca.pem",rca.read_bytes()),("ui-cert.pem",rcert.read_bytes()),("ui-key.pem",rkey.read_bytes())):write(dir/name,raw,gid=65534,mode=0o440)
    pins=(binding.native.digest,binding.digest,native["approval"].digest,native["key_sha"],reviewer_policy_sha,scratch_sha)
    app=s.prefix+"-reviewer";item=s.create(app,["--network",native["ui_network"],"--ip",native["reviewer_ui_ip"],"--network-alias","product-review.smarton.invalid","--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE=1","--mount",mount(dir,"/run/smarton-product-test-reviewer-native"),"--mount",mount(state,"/run/smarton-product-test-reviewer-state",False),native["reviewer_image"],*pins])
    need(item["Image"]==native["reviewer_image_id"])
    pin=check_cert(rca.read_bytes(),rcert.read_bytes(),["product-review.smarton.invalid"])
    def health():
        q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(rca),"--pinnedpubkey","sha256//"+pin,"--resolve","product-review.smarton.invalid:443:"+native["reviewer_ui_ip"],"-o","/dev/null","-w","%{http_code}",REVIEW_ORIGIN+"/"],capture_output=True,timeout=4)
        return q.returncode==0 and q.stdout==b"404"
    prep=min(time.time()+25,until);wait(health,prep);preauth_network_stability(operator_until=until,preparation_until=prep,health=health)
    return item,state/"initial.sqlite",pin
def _start_reviewer_child(s,native,pin,until,browser_dir):
    pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,65534))
    mkdir(browser_dir,0o750,0,pw.pw_gid);plan=browser_dir/"reviewer-plan.json"
    raw=canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_INITIAL_BROWSER_V1",issuer_ip=native["issuer_ip"],reviewer_ip=native["reviewer_ui_ip"],ui_cidr=native["ui_cidr"],issuer_pin=native["issuer_pin"],reviewer_pin=pin,reviewer=asdict(native["reviewer"]),expires_at=until));write(plan,raw,gid=pw.pw_gid,mode=0o440)
    proc=subprocess.Popen(["setpriv","--reuid",str(pw.pw_uid),"--regid",str(pw.pw_gid),"--clear-groups",sys.executable,"-B",str(ROOT/REVIEWER_CHILD),str(plan),digest(raw)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={**os.environ,"SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE":"1","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
    return proc,pw.pw_uid,plan,digest(raw)
# Fixed read-only continuation refusal observations. Marker presence is
# linkage evidence only, never a signed approval or actual authority.
SETUP_FILES={"candidate":"independent-owner-current-candidate.json","policy_used":"independent-external-policy-used","actor_once":"independent-owner-current-authorize-once",
 "actor_decision":"independent-owner-current-decision.json","actor_signature":"independent-owner-current-decision.sig","owner_once":"owner-current-sign-once",
 "owner_approval":"owner-current-approval.json","owner_signature":"owner-current-approval.sig","host_once":"owner-current-host-sign-once",
 "host_approval":"continued-host-approval.json","host_signature":"continued-host-approval.sig","phase_lock":"phase.lock"}
PERMIT_FILES={"policy_once":"policy-issue-once","policy":"policy.json","policy_signature":"policy.sig"}
def _marker_shape(path):
    try:
        a=path.lstat()
        if stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=16384:return True
        return None
    except FileNotFoundError:return False
    except Exception:return None
def _reviewer_phase_counts(path):
    try:
        parent=path.parent.lstat();need(path.parent.resolve()==path.parent and stat.S_ISDIR(parent.st_mode) and (parent.st_uid,parent.st_gid,stat.S_IMODE(parent.st_mode))==(65534,65534,0o700))
        a=path.lstat();need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(65534,65534,0o600,1))
        db=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)
        try:
            db.execute("PRAGMA query_only=ON")
            rows=db.execute("SELECT phase,count(*) FROM initial GROUP BY phase").fetchall()
        finally:db.close()
        b=path.lstat();need((a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink)==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink))
        counts={"OPEN":0,"CLAIMED":0,"VERIFYING":0,"VERIFIED":0}
        need(all(type(x) is tuple and len(x)==2 and x[0] in counts and type(x[1]) is int and 0<=x[1]<=1 for x in rows) and sum(x[1] for x in rows)<=1)
        for phase,n in rows:counts[phase]=n
        return counts
    except Exception:return None
def setup_failure_observation(s):
    out={"work_markers":None,"permit_markers":None,"reviewer_initial_rows":None,"phase_peers":{}}
    try:
        work=s.work;a=work.lstat();need(work.is_absolute() and work.resolve()==work and work.name==s.prefix and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
        out["work_markers"]={k:_marker_shape(work/name) for k,name in SETUP_FILES.items()}
        out["reviewer_initial_rows"]=_reviewer_phase_counts(work/"reviewer-state"/"initial.sqlite")
    except Exception:pass
    try:
        permit=Path("/run/smarton-current115-product-test-owner-current-authorizer");a=permit.lstat();need(permit.resolve()==permit and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
        out["permit_markers"]={k:_marker_shape(permit/name) for k,name in PERMIT_FILES.items()}
    except Exception:pass
    for phase in ("start","a01"):
        try:
            name=s.prefix+"-"+phase+"-client";v=inspect_resource("container",name)
            if v is None:out["phase_peers"][phase]="absent";continue
            need(v["Config"]["Labels"].get(BUSINESS_LABEL)==s.token);no_ports(v)
            st=v["State"]["Status"];out["phase_peers"][phase]=st if st in ("created","running","paused","restarting","exited","dead","removing") else "unknown"
        except Exception:out["phase_peers"][phase]="unknown"
    return out
def consume_exact_setup_diagnostic():
    # Separately reviewed shared module owns the finite allowlist and consumes
    # its actual child diagnostic once. No raw exception output fallback.
    try:
        from tests.deploy.current115_product_test_continued_signer_setup import consume_setup_diagnostic
        from tests.deploy.current115_product_test_continued_diagnostic import validate_setup_diagnostic
        value=consume_setup_diagnostic();return value if validate_setup_diagnostic(value) is True else None
    except Exception:return None
def consume_exact_setup_live_host_observation():
    # The shared setup captures this before any relay stop/retirement. No raw
    # stream, exception text or later stopped-peer inference is accepted.
    try:
        from tests.deploy.current115_product_test_continued_signer_setup import consume_setup_live_host_observation,validate_setup_live_host_observation
        value=consume_setup_live_host_observation();return value if validate_setup_live_host_observation(value) is True else None
    except Exception:return None
def consume_exact_owner_current_diagnostic():
    try:
        from tests.deploy.current115_product_test_owner_current_diagnostic import consume_owner_current_diagnostic,validate_owner_current_diagnostic
        v=consume_owner_current_diagnostic();return v if validate_owner_current_diagnostic(v) is True else None
    except Exception:return None
def consume_exact_owner_host_diagnostic():
    try:
        from tests.deploy.current115_product_test_continued_host import consume_owner_host_diagnostic,validate_owner_host_diagnostic
        v=consume_owner_host_diagnostic();return v if validate_owner_host_diagnostic(v) is True else None
    except Exception:return None
def owner_current_readonly_counts(s,binding,scratch,runtime):
    # Read only the exact signed request and its tenant's current policy
    # window. A missing/unavailable observation is never reported as zero.
    try:
        from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
        from tests.deploy.current115_product_test_business_scratch import read_only,literal
        need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and runtime==s.prefix+"-runtime")
        actual=s.owned("container",runtime);need(actual["Id"]==scratch["target_container_id"] and actual["Image"]==scratch["target_image_id"] and actual["State"]["Running"] is True)
        b=binding.record();t=literal(b["tenant"]);subject=literal(b["actors"]["customer_subject"]);key=literal(b["request_key"])
        q="SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=("+t+","+subject+","+key+"))::text||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id="+t+")::text||'|'||coalesce((SELECT (valid_until>clock_timestamp())::text FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id="+t+" ORDER BY version DESC LIMIT 1),'none')"
        raw=read_only(runtime,q);m=re.fullmatch(r"(0|[1-9][0-9]{0,2})\|(0|[1-9][0-9]{0,2})\|(true|false|none)",raw)
        if m is None:return None
        run_count,window_count=map(int,m.groups()[:2]);valid=m.group(3)
        if (window_count==0)!=(valid=="none"):return None
        return {"run_rows":run_count,"window_rows":window_count,"latest_window_valid":None if valid=="none" else valid=="true"}
    except Exception:return None
def continued_check_adapter(installer_check):
    """Preserve exact historical check(n,actual,expected=True) equality.
    Root installer records only a passed boolean, never a raw result.
    """
    need(callable(installer_check))
    def check(name,actual,expected=True):
        if actual!=expected:raise AssertionError(name)
        installer_check(name,True)
    return check
_STRICT40_PARENT_CHECKPOINTS=frozenset(["before_child_started","after_child_started","before_role_retirement","before_old_browser_retirement","after_old_browser_retirement","before_phase1_handoff","after_phase1_handoff","before_old_identity_retirement","after_old_identity_retirement","before_child_retired","after_child_retired","before_identity_only_wrapper","after_identity_only_wrapper"])

def _strict40_clock():
    try:return time.monotonic()
    except Exception:return None

def _strict40_checkpoint(enabled,label,started,old_until=None,original=None):
    # Best-effort fixed synthetic diagnostics must never interrupt cleanup.
    if enabled is not True:return
    try:
        if label not in _STRICT40_PARENT_CHECKPOINTS:return
        elapsed=max(0,min(900000,int((time.monotonic()-started)*1000))) if type(started) in (int,float) else -1
        row={"strict40_parent_checkpoint":label,"elapsed_ms":elapsed,"production":False}
        if type(old_until) is int:row["old_clock_remaining_s"]=max(0,min(900,int(old_until-time.time())))
        if type(original) is int:row["original_remaining_s"]=max(0,min(900,int(original/1000000-time.time())))
        print(json.dumps(row,sort_keys=True),flush=True)
    except Exception:pass

def _continue_fresh(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check,phase1_only,retired_revalidation=False,identity_preliminary=False,evidence_only=False,fixture_profile="strict40"):
    """One genuine same-live owner/current continuation; no other scratch.
    Independent signer/host process is separately reviewed, never generated
    by this supervisor or browser. Root phase and panel guards remain HOLD.
    """
    gate();need(time.time()<until and len(session_digest)==32 and type(phase1_only) is bool)
    from tests.deploy.current115_product_test_phase1_handoff import require_mode
    require_mode(phase1_only)
    from tests.deploy.current115_product_test_phase1_retired_revalidation import require_revalidation_mode
    require_revalidation_mode(retired_revalidation);need(not retired_revalidation or phase1_only is True)
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import require_preliminary_mode
    require_preliminary_mode(identity_preliminary);need(not identity_preliminary or retired_revalidation is True)
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39") and (fixture_profile=="strict40" or identity_preliminary is True))
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
    require_evidence_mode(evidence_only);need(not evidence_only or (retired_revalidation is True and identity_preliminary is False))
    # Only exact separately reviewed signer setup implementation may supply
    # protected external decision and two independent signatures.
    from tests.deploy.current115_product_test_continued_signer_setup import independently_authorize_fresh_continuation
    from tests.deploy.current115_product_test_owner_current_panel import ProductTestOwnerCurrentPanel
    from tests.deploy.current115_product_test_live_owner_current_continuation import continue_new_product_test_queued,continue_new_product_test_start_only
    from ipaddress import IPv4Network
    diagnostic_start=_strict40_clock()
    def trace(label):
        try:_strict40_checkpoint(identity_preliminary,label,diagnostic_start,until,getattr(phase1_before,"deadline_us",None))
        except Exception:pass
    panel=None;host=None;browser=None;live=None;phase1_before=None;old_key_fingerprints=None;old_identity_binding=None;old_public=None;stage="phase_pki";browser_dir=Path("/tmp")/(s.prefix+"-reviewer-browser")
    need(not browser_dir.exists())
    try:
        keys=_reviewer_keys(native);policy=ReviewerPolicy.from_binding(binding,native["approval"],keys,now=int(time.time()))
        if retired_revalidation:
            from tests.deploy.current115_product_test_phase1_retired_revalidation import capture_old_key_fingerprints
            old_key_fingerprints=capture_old_key_fingerprints(native,keys,binding)
        net=IPv4Network(scratch["private_cidr"],strict=True);start_ip=str(net.network_address+13);a01_ip=str(net.network_address+14)
        phase_pki=prepare_phase_pki(s.work/"continued-phase-pki",binding=binding,scratch=scratch,server_ca=runtime_dir/"server-ca.pem",customer_ca=runtime_dir/"client-ca.pem",customer_crl=runtime_dir/"client-crl.pem",start_ip=start_ip,a01_ip=a01_ip)
        stage="reviewer_app"
        item,state,pin=_start_reviewer(s,binding,native,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,until)
        stage="reviewer_browser"
        browser,uid,plan,plan_sha=_start_reviewer_child(s,native,pin,until,browser_dir)
        remaining=until-time.time();need(remaining>0 and bool(select.select([browser.stdout],[],[],remaining)[0]))
        event=browser.stdout.readline(256);need(event.startswith(REVIEWER_EVENT) and len(event)==len(REVIEWER_EVENT)+65 and event.endswith(b"\n"))
        reviewer_session_sha=event[len(REVIEWER_EVENT):-1].decode("ascii");need(re.fullmatch(r"[a-f0-9]{64}",reviewer_session_sha) is not None)
        a=state.lstat();inode=(a.st_dev,a.st_ino);observed=observe_initial_identity(state,policy,reviewer_session_sha,file_identity=inode,now=int(time.time()));need(observed.binding_sha==binding.digest)
        witness_path=_live_browser_witness(s,browser,plan,plan_sha,uid,reviewer_session_sha,binding)
        check("actual_continued_distinct_native_reviewer_initial_identity_only",True)
        # Signer independently rechecks ACTUAL current request/session,
        # reviewer browser/app and reserved relay identity; output protected
        # files are never generated by this app or caller.
        stage="independent_owner_host_signatures"
        setup_result=independently_authorize_fresh_continuation(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=app,customer_pins=exact_pins,session_digest=session_digest,native=native,reviewer_app=item["Id"],reviewer_state=state,reviewer_inode=inode,reviewer_policy=policy,reviewer_session_sha=reviewer_session_sha,reviewer_browser_witness=witness_path,relay_image=native["relay_image"],relay_image_id=native["relay_image_id"],phase_pki=phase_pki,socket_dir=socket_dir,existing_browser_password=creds["passwords"]["browser_session_runtime"],customer_operator_public_sha=customer_operator_public_sha,expires_at=min(until,observed.expires_at),capture_old_public=retired_revalidation,evidence_only=evidence_only,evidence_intent_fd=s.evidence_intent_fds[0] if evidence_only else None,evidence_intent_pin_fd=s.evidence_intent_fds[1] if evidence_only else None,preliminary_only=identity_preliminary,preliminary_intent_fd=s.identity_intent_fds[0] if identity_preliminary else None,preliminary_intent_pin_fd=s.identity_intent_fds[1] if identity_preliminary else None)
        if evidence_only:
            from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import FreshEvidenceSetupResult
            from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FreshEvidenceController
            need(type(setup_result) is FreshEvidenceSetupResult and type(setup_result.controller) is FreshEvidenceController)
            s.fresh_evidence_controller=setup_result.controller
            setup_result=setup_result.old_setup
        elif identity_preliminary:
            from tests.deploy.current115_product_test_phase2_preliminary_parent import PreliminarySetupResult
            from tests.deploy.current115_product_test_phase2_preliminary_observer import PreliminaryObserverController
            need(type(setup_result) is PreliminarySetupResult and type(setup_result.controller) is PreliminaryObserverController)
            s.preliminary_controller=setup_result.controller
            setup_result=setup_result.old_setup
        if retired_revalidation:
            from tests.deploy.current115_product_test_old_public_custody import OldPublicSetupResult,OldPublicCustodyObservation
            need(type(setup_result) is OldPublicSetupResult and type(setup_result.old_public) is OldPublicCustodyObservation and setup_result.old_public.execution_authorized is False)
            live,old_public=setup_result.live,setup_result.old_public
        else:live=setup_result
        del setup_result
        need(type(live) is LiveContext and live.binding==binding and live.scratch==scratch and live.session_digest==session_digest)
        stage="continued_host"
        host=ProductTestContinuedHost(live,s.operator_stage);permission=host.verify_owner_current_permission(binding,scratch,session_digest)
        if retired_revalidation:
            from tests.deploy.current115_product_test_phase1_retired_revalidation import capture_old_identity_binding
            old_identity_binding=capture_old_identity_binding(live,binding,scratch,session_digest,permission)
        continued_check=continued_check_adapter(check)
        panel=ProductTestOwnerCurrentPanel(host,binding,scratch,session_digest,permission,continued_check);host.attach_panel(panel)
        stage="owner_current";evidence_checkpoint="start_prefix";reset_owner_host_diagnostic()
        if phase1_only:
            from tests.deploy.current115_product_test_phase1_handoff import observe_phase1
            continue_new_product_test_start_only(panel=panel,binding=binding,scratch=scratch,actual_session_digest=session_digest,permission=permission,check=continued_check,prepared_code=s.prepared_owner_current_code,fixture_profile=fixture_profile)
            evidence_checkpoint="parent_projection"
            phase1_before=observe_phase1(s=s,binding=binding,scratch=scratch,runtime=runtime)
            check("actual_phase1_canonical_readonly_projection",True)
            if evidence_only:
                evidence_checkpoint="child_started"
                from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import advance_fresh_evidence_started
                advance_fresh_evidence_started(s.fresh_evidence_controller,s=s,binding=binding,scratch=scratch,runtime=runtime)
                check("actual_phase2_evidence_child_start_current",True)
            elif identity_preliminary:
                from tests.deploy.current115_product_test_phase2_preliminary_observer import advance_preliminary_started
                trace("before_child_started")
                advance_preliminary_started(s.preliminary_controller,s=s,binding=binding,scratch=scratch,runtime=runtime)
                trace("after_child_started")
        else:
            capsule=continue_new_product_test_queued(panel=panel,binding=binding,scratch=scratch,actual_session_digest=session_digest,permission=permission,check=continued_check,prepared_code=s.prepared_owner_current_code)
            need(capsule.execution_authorized is False);check("actual_continued_owner_current_capsule_execution_held",True)
    except Exception as exc:
        from tests.deploy.current115_product_test_business_scratch import failure_category
        category,err=failure_category(exc);result={"continued_fixture_failure":True,"stage":stage,"category":category,"errno":err,"production":False}
        if stage=="independent_owner_host_signatures":result.update(setup_diagnostic=consume_exact_setup_diagnostic(),setup_live_host_before_cleanup=consume_exact_setup_live_host_observation(),setup_observation=setup_failure_observation(s))
        if stage=="owner_current":
            result.update(owner_current_diagnostic=consume_exact_owner_current_diagnostic(),owner_host_diagnostic=consume_exact_owner_host_diagnostic(),owner_current_readonly_counts=owner_current_readonly_counts(s,binding,scratch,runtime))
            if evidence_only:result["fresh_evidence_checkpoint"]=evidence_checkpoint
        print(json.dumps(result,sort_keys=True),flush=True);raise
    finally:
        trace("before_role_retirement")
        try:
            if panel is not None:
                panel.retire_product_test_owner_current_roles();need(panel.verify_product_test_owner_current_retirement() is True);check("actual_continued_owner_current_roles_and_peer_retirement",True)
            elif host is not None:
                # No panel role activation occurred; restore only exact phase.
                need(host.restore_customer_only_phase() is True and host.verify_retirement() is True)
        finally:
            trace("before_old_browser_retirement")
            try:
                if browser is not None and browser.poll() is None:
                    browser.stdin.write(b"RETIRE_ONLY\n");browser.stdin.flush()
                    if bool(select.select([browser.stdout],[],[],3)[0]):need(browser.stdout.readline(256)==b"PRODUCT_TEST_REVIEWER_INITIAL_RETIRED\n")
            finally:
                terminate_browser_group(browser)
                if browser is not None:
                    for stream in (browser.stdin,browser.stdout):
                        if stream is not None:stream.close()
                if browser_dir.exists():need(browser_dir.is_dir() and not browser_dir.is_symlink() and browser_dir.name==s.prefix+"-reviewer-browser");shutil.rmtree(browser_dir)
                if live is not None:os.close(live.lock_fd)
        trace("after_old_browser_retirement")
    if phase1_only:
        from tests.deploy.current115_product_test_phase1_handoff import finish_phase1_handoff
        trace("before_phase1_handoff")
        result=finish_phase1_handoff(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=app,panel=panel,host=host,live=live,browser=browser,browser_dir=browser_dir,phase1_before=phase1_before)
        trace("after_phase1_handoff")
        need(result.execution_authorized is False)
        check("actual_phase1_same_live_retired_handoff_no_A01",True)
        if retired_revalidation:
            if evidence_only:
                from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import retire_identity_for_evidence
                context=retire_identity_for_evidence(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=app,panel=panel,host=host,live=live,native=native,phase1=result,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public)
            elif identity_preliminary:
                from tests.deploy.current115_product_test_phase1_retired_revalidation import retire_identity_for_preliminary
                trace("before_old_identity_retirement")
                context=retire_identity_for_preliminary(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=app,panel=panel,host=host,live=live,native=native,phase1=result,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public)
                trace("after_old_identity_retirement")
            else:
                from tests.deploy.current115_product_test_phase1_retired_revalidation import retire_identity_revalidate_only
                need(retire_identity_revalidate_only(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=app,panel=panel,host=host,live=live,native=native,phase1=result,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public) is None)
            del old_public,old_identity_binding,old_key_fingerprints
            check("actual_phase1_retired_native_identity_and_lock_absent",True)
            check("actual_phase1_retired_runtime_only_current_twice",True)
            check("actual_phase1_old_root_public_triple_bound_retired",True)
            if evidence_only:
                from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import advance_fresh_evidence_retired
                advance_fresh_evidence_retired(s.fresh_evidence_controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context)
                check("actual_phase2_evidence_child_retired_current",True)
            elif identity_preliminary:
                from tests.deploy.current115_product_test_phase2_preliminary_observer import advance_preliminary_retired
                trace("before_child_retired")
                advance_preliminary_retired(s.preliminary_controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context)
                trace("after_child_retired")
        # No persistent handoff or positive phase2. Normal caller now performs
        # original archive integrity verification and owned scratch teardown.
        del result
        if identity_preliminary or evidence_only:return context

def continue_fresh(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check):
    return _continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=customer_operator_public_sha,until=until,check=check,phase1_only=False)

def continue_fresh_phase1(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check):
    from tests.deploy.current115_product_test_phase1_handoff import gate as phase1_gate
    phase1_gate()
    return _continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=customer_operator_public_sha,until=until,check=check,phase1_only=True)

def continue_fresh_phase1_revalidation(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check):
    from tests.deploy.current115_product_test_phase1_retired_revalidation import gate as revalidation_gate
    revalidation_gate()
    return _continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=customer_operator_public_sha,until=until,check=check,phase1_only=True,retired_revalidation=True)

def continue_fresh_identity_preliminary(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check,fixture_profile="strict40"):
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as preliminary_gate,run_preliminary_identity_only
    preliminary_gate()
    context=_continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=customer_operator_public_sha,until=until,check=check,phase1_only=True,retired_revalidation=True,identity_preliminary=True,fixture_profile=fixture_profile)
    # The completed old frame is gone. Do not pass its session/credential
    # material into the new fixed preliminary host entry.
    del native,session_digest,creds,exact_pins,approved_native,braw,rca,rcert,rkey
    need(type(s.identity_intent_fds) is tuple and len(s.identity_intent_fds)==2)
    diagnostic_start=_strict40_clock()
    _strict40_checkpoint(True,"before_identity_only_wrapper",diagnostic_start)
    need(run_preliminary_identity_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=s.prepared_identity_images,intent_fd=s.identity_intent_fds[0],intent_pin_fd=s.identity_intent_fds[1],controller=s.preliminary_controller,check=check) is None)
    _strict40_checkpoint(True,"after_identity_only_wrapper",diagnostic_start)
    del context

def continue_fresh_issuer_evidence(*,s,binding,scratch,native,runtime,app,session_digest,exact_pins,approved_native,braw,reviewer_policy_sha,scratch_sha,rca,rcert,rkey,runtime_dir,socket_dir,creds,customer_operator_public_sha,until,check):
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate as evidence_gate
    from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import run_fresh_issuer_only
    evidence_gate()
    context=_continue_fresh(s=s,binding=binding,scratch=scratch,native=native,runtime=runtime,app=app,session_digest=session_digest,exact_pins=exact_pins,approved_native=approved_native,braw=braw,reviewer_policy_sha=reviewer_policy_sha,scratch_sha=scratch_sha,rca=rca,rcert=rcert,rkey=rkey,runtime_dir=runtime_dir,socket_dir=socket_dir,creds=creds,customer_operator_public_sha=customer_operator_public_sha,until=until,check=check,phase1_only=True,retired_revalidation=True,evidence_only=True)
    del native,session_digest,creds,exact_pins,approved_native,braw,rca,rcert,rkey
    need(run_fresh_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=s.prepared_evidence_images,controller=s.fresh_evidence_controller,check=check) is None)
    del context

def _main(phase1_only,retired_revalidation=False,identity_preliminary=False,intent_fd=None,intent_pin_fd=None,evidence_only=False,fixture_profile="strict40"):
    gate();need(type(phase1_only) is bool)
    from tests.deploy.current115_product_test_phase1_handoff import require_mode
    require_mode(phase1_only)
    from tests.deploy.current115_product_test_phase1_retired_revalidation import require_revalidation_mode
    require_revalidation_mode(retired_revalidation);need(not retired_revalidation or phase1_only is True)
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import require_preliminary_mode
    require_preliminary_mode(identity_preliminary);need(not identity_preliminary or retired_revalidation is True)
    need(type(fixture_profile) is str and fixture_profile in ("strict40","strict39") and (fixture_profile=="strict40" or identity_preliminary is True))
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
    require_evidence_mode(evidence_only);need(not evidence_only or (retired_revalidation is True and identity_preliminary is False))
    if evidence_only:
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import read_fresh_evidence_intent_fds
        need(type(intent_fd) is int and type(intent_pin_fd) is int and intent_fd>=3 and intent_pin_fd>=3 and intent_fd!=intent_pin_fd)
        need(read_fresh_evidence_intent_fds(intent_fd,intent_pin_fd).execution_authorized is False)
    elif identity_preliminary:
        from tests.deploy.current115_product_test_phase2_preliminary_parent import gate as preliminary_parent_gate
        preliminary_parent_gate()
        from tests.deploy.current115_product_test_post_start_a01_identity_provenance import read_reviewed_intent_fds
        need(type(intent_fd) is int and type(intent_pin_fd) is int and intent_fd>=3 and intent_pin_fd>=3 and intent_fd!=intent_pin_fd)
        need(read_reviewed_intent_fds(intent_fd,intent_pin_fd).execution_authorized is False)
    else:need(intent_fd is None and intent_pin_fd is None)
    identity,customer=compile_continued_sources(identity_preliminary=identity_preliminary,evidence_only=evidence_only)
    i={"__name__":"continued_native_identity","__file__":str(ROOT/IDENTITY_SOURCE)};exec(compile(identity,"<reviewed-continued-native-identity>","exec"),i)
    c={"__name__":"continued_customer_source","__file__":str(ROOT/CUSTOMER_SOURCE)};exec(compile(customer,"<reviewed-continued-customer>","exec"),c)
    c["fresh_identity_only"]=i["fresh_identity_only"];c["build_continued_runtime"]=build_continued_runtime;c["continue_fresh"]=continue_fresh_issuer_evidence if evidence_only else continue_fresh_identity_preliminary if identity_preliminary else continue_fresh_phase1_revalidation if retired_revalidation else continue_fresh_phase1 if phase1_only else continue_fresh;c["short_socket_path"]=short_socket_path;c["prepare_operator_stage"]=prepare_operator_stage;c["prepare_owner_current_code"]=prepare_owner_current_code;c["retire_operator_stage"]=retire_operator_stage;c["START_CN"]=START_CN;c["apply_continued_customer_policy"]=apply_continued_customer_policy
    if identity_preliminary:
        if fixture_profile=="strict39":
            from functools import partial
            c["prepare_owner_current_code"]=partial(prepare_owner_current_code,fixture_profile="strict39")
            c["continue_fresh"]=partial(continue_fresh_identity_preliminary,fixture_profile="strict39")
        from tests.deploy.current115_product_test_phase2_strict40_native_resources import prepare_images_before_clock as prepare_identity_images_before_clock,retire_prepared_images as retire_prepared_identity_images
        from tests.deploy.current115_product_test_phase2_preliminary_observer import register_preliminary_work,retire_preliminary_child,verify_preliminary_child_absent,verify_preliminary_custody_absent
        c["prepare_identity_images_before_clock"]=prepare_identity_images_before_clock;c["retire_prepared_identity_images"]=retire_prepared_identity_images;c["preliminary_intent_fd"]=intent_fd;c["preliminary_intent_pin_fd"]=intent_pin_fd
        c["register_preliminary_work"]=register_preliminary_work;c["retire_preliminary_child"]=retire_preliminary_child;c["verify_preliminary_child_absent"]=verify_preliminary_child_absent;c["verify_preliminary_custody_absent"]=verify_preliminary_custody_absent
    if evidence_only:
        from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import prepare_evidence_images_before_clock,retire_evidence_images
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import retire_fresh_evidence_child,verify_fresh_evidence_child_absent,register_fresh_evidence_work
        c["prepare_evidence_images_before_clock"]=prepare_evidence_images_before_clock;c["retire_evidence_images"]=retire_evidence_images;c["retire_fresh_evidence_child"]=retire_fresh_evidence_child;c["verify_fresh_evidence_child_absent"]=verify_fresh_evidence_child_absent;c["register_fresh_evidence_work"]=register_fresh_evidence_work
        c["evidence_intent_fd"]=intent_fd;c["evidence_intent_pin_fd"]=intent_pin_fd
    if evidence_only:
        from tests.deploy.current115_product_test_phase2_fresh_evidence_installer import _run_evidence_installer
        return _run_evidence_installer(c["actual_request_only"])
    if identity_preliminary:
        from tests.deploy.current115_product_test_phase2_preliminary_installer import _run_preliminary_installer
        return _run_preliminary_installer(c["actual_request_only"])
    from customer_prospective115_host_compose_ci import main as install_main
    install_main(runtime_test=c["actual_request_only"])
def main():return _main(False)

def main_phase1():
    """Distinct default-off phase1-only entry; future launcher review required."""
    return _main(True)

def main_two_phase_revalidation():
    """Dormant old identity retirement/revalidation evidence only; no phase2."""
    from tests.deploy.current115_product_test_phase1_retired_revalidation import gate as revalidation_gate
    revalidation_gate()
    return _main(True,retired_revalidation=True)

def main_identity_preliminary(*,intent_fd=None,intent_pin_fd=None,fixture_profile="strict40"):
    """Dormant distinct same-live preliminary identity-only route; HOLD."""
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as preliminary_gate
    preliminary_gate()
    return _main(True,retired_revalidation=True,identity_preliminary=True,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd,fixture_profile=fixture_profile)

def main_fresh_issuer_evidence(*,intent_fd=None,intent_pin_fd=None):
    """Separate evidence-only route, no preliminary signing or reviewer."""
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate as evidence_gate
    evidence_gate()
    return _main(True,retired_revalidation=True,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd,evidence_only=True)

if __name__=="__main__":
    try:main()
    except Exception:print("PRODUCT_TEST_CONTINUED_SUPERVISOR_HOLD",flush=True);raise SystemExit(78)
