"""Dormant independent fresh issuer-only evidence route.

Separate from the full identity preliminary path. No reviewer container,
browser, signing, stopped-app, MFA, A01, role, consent or provider action.
No preliminary signing intent or material accepted. Actual gates CLOSED.
"""
from pathlib import Path
from hashlib import sha1
from ipaddress import IPv4Network
import os,stat,time
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,need,canonical,digest
from tests.deploy import current115_product_test_post_start_a01_native_host as host
from tests.deploy import current115_product_test_post_start_a01_native_observer as native_obs
from tests.deploy import current115_product_test_post_start_a01_native_locator as locator
from tests.deploy import current115_product_test_phase2_dual_topology_observer as dual
from tests.deploy import current115_product_test_phase2_fresh_issuer_native_adapter as adapter
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext
from tests.deploy.current115_product_test_native_scratch import protected_read,write,owned,inspect_resource

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_FRESH_ISSUER_ONLY_PINS=(
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
    ("tests/deploy/current115_product_test_post_start_a01_native_observer.py","e3451ad71de5486b4f7ff806e2a3b16f3cf26d33"),
    ("tests/deploy/current115_product_test_post_start_a01_native_locator.py","eafb474845363255f417913aa101363f67ab79a4"),
    ("tests/deploy/current115_product_test_post_start_a01_native_effective_config.py","8d114a612000152d89f7769cad5647124605f9d9"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_phase2_dual_topology_observer.py","c2cc16887cf3ea87eed75b117b4748aa926af057"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_phase2_fresh_issuer_native_adapter.py","3525d0af8b0f8afadf911121e0e601a5019b026e"),
    ("tests/deploy/current115_product_test_phase2_old_native_live_observer.py","33fa57dff5fe040d5affc7bad06eac1cabe03fcb"),
)
EVIDENCE_ENV="SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY"

def gate():
    # Only the separate exact evidence profile; ordinary full native gates
    # remain unchanged. Outer launcher pins this module, not vice versa.
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate as parent_gate
    parent_gate()
    need(os.geteuid()==0 and os.getenv(EVIDENCE_ENV)=="yes" and os.getenv("SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY") is None)
    required={
        "tests/deploy/current115_product_test_post_start_a01_native_host.py",
        "tests/deploy/current115_product_test_post_start_a01_native_observer.py",
        "tests/deploy/current115_product_test_post_start_a01_native_locator.py",
        "tests/deploy/current115_product_test_post_start_a01_native_effective_config.py",
        "tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py",
        "tests/deploy/current115_product_test_native_scratch.py",
        "tests/deploy/current115_product_test_native_scratch_operator.py",
        "tests/deploy/current115_product_test_native_scratch_supervisor.py",
        "tests/deploy/current115_product_test_business_identity_only.py",
        "tests/deploy/current115_product_test_phase2_dual_topology_observer.py",
        "internal/runtime/current115_product_test_native_identity.py",
        "internal/runtime/current115_product_test_profile.py",
        "tests/deploy/current115_product_test_phase2_fresh_issuer_native_adapter.py",
        "tests/deploy/current115_product_test_phase2_old_native_live_observer.py",
    }
    need(type(REVIEWED_FRESH_ISSUER_ONLY_PINS) is tuple and len(REVIEWED_FRESH_ISSUER_ONLY_PINS)==len(required) and {p for p,_ in REVIEWED_FRESH_ISSUER_ONLY_PINS}==required)
    for path,want in REVIEWED_FRESH_ISSUER_ONLY_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def _current(s,binding,scratch,runtime,context):
    gate()
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import verify_evidence_retired_current
    need(type(context) is RetiredIdentityOnlyContext and context.execution_authorized is False)
    phase=verify_evidence_retired_current(s,binding,scratch,runtime,context)
    need(phase==context.phase1.phase1 and phase.execution_authorized is False)
    return phase

def _no_preliminary_material(work):
    # Absence check only. Never import/launch the preliminary custody actor.
    need(not os.path.lexists(Path("/run/smarton-current115-product-test-post-start-a01-identity-only")))
    for name in ("phase2-identity-only-custody-owner.json","phase2-identity-only-prepare-attempt-once",
                 "phase2-identity-only-custody.lock","phase2-identity-only-custody-lock.pin"):
        need(not os.path.lexists(work/name))

def prepare_evidence_images_before_clock():
    gate()
    prepared=adapter.prepare_images();need(type(prepared) is host.PreparedImages and type(prepared.resource) is host.Supervisor)
    try:
        n=prepared.resource
        expected={("image",prepared.issuer_image),("image",prepared.reviewer_image)}
        need(n.work_created is True and set(n.reserved)==expected and len(n.reserved)==2 and dual._label_inventory(n.token)==expected)
        need(not any(n.work.iterdir()) and not os.path.lexists(n.browser_dir))
        return prepared
    except Exception:
        adapter.cleanup(prepared);raise

def retire_evidence_images(prepared):
    # Expiry-independent exact ownership cleanup, not evidence of issuance.
    gate();need(type(prepared) is host.PreparedImages and type(prepared.resource) is host.Supervisor)
    adapter.cleanup(prepared)

def _distinct_public(*,fresh,old_approval_sha,old_dual_sha,old_keys,old_cluster,old_ca,old_leaf,actors,tenant,old_subs,deadline_us):
    """Public metadata comparison only, callers must retain actual evidence."""
    need(type(fresh) is native_obs.NativeIssuerObservation and fresh.execution_authorized is False and
        type(fresh.approval) is NativePrecursorApproval and fresh.approval.digest!=old_approval_sha and fresh.native_key_policy_sha!=old_dual_sha)
    a=fresh.approval.record()
    need((a["actors"],a["tenant"])==(actors,tenant) and
        len({a["customer_external_sub"],a["reviewer_external_sub"]})==2 and not ({a["customer_external_sub"],a["reviewer_external_sub"]}&set(old_subs)))
    need(a["identity_db_cluster"]!=old_cluster and a["issuer_ca_sha"]!=old_ca and a["issuer_cert_sha"]!=old_leaf)
    need(type(old_keys) is tuple and bool(old_keys) and bool(fresh.public_spki) and
        not ({k for k,_ in old_keys}&{k for k,_ in fresh.public_spki}) and not ({p for _,p in old_keys}&{p for _,p in fresh.public_spki}))
    need(type(deadline_us) is int and int(time.time())*1000000<fresh.expires_at*1000000<=deadline_us and fresh.expires_at==a["expires_at"])

def observe_evidence_dual_issuer_only(*,s,binding,scratch,runtime,context,prepared,native):
    """Evidence-only actual original+issuer read. Not full preliminary API."""
    started_ns=time.monotonic_ns();stage="read_dual_current"
    try:
        gate();first=_current(s,binding,scratch,runtime,context)
        _no_preliminary_material(s.work)
        stage="read_dual_inventory"
        inventory=dual._prepared_inventory(prepared,native,dual.ISSUER_ONLY)
        stage="read_dual_native"
        observed=adapter.observe_issuer_only(native)
        stage="read_dual_topology"
        dual._exact_native_topology(scratch,context,prepared,native,dual.ISSUER_ONLY,observed,inventory)
        old=context.old_identity;need(type(old) is NativePrecursorApproval)
        a=old.record();b=binding.record()
        need(old.digest==b["identity_approval_sha"] and (a["actors"],a["tenant"],a["customer_external_sub"],a["reviewer_external_sub"])==
            (b["actors"],b["tenant"],b["customer_external_sub"],b["reviewer_external_sub"]))
        stage="read_dual_disjoint"
        _distinct_public(fresh=observed,old_approval_sha=old.digest,old_dual_sha=b["native_key_policy_sha"],old_keys=context.facts.old_key_fingerprints,
            old_cluster=a["identity_db_cluster"],old_ca=a["issuer_ca_sha"],old_leaf=a["issuer_cert_sha"],actors=b["actors"],tenant=b["tenant"],
            old_subs=(b["customer_external_sub"],b["reviewer_external_sub"]),deadline_us=first.deadline_us)
        need(observed.approval.record()["identity_db_cluster"]!=scratch["cluster_identifier"])
        stage="read_dual_repeat"
        after=_current(s,binding,scratch,runtime,context);need(after==first and dual._prepared_inventory(prepared,native,dual.ISSUER_ONLY)==inventory)
        stage="read_dual_repeat_topology"
        dual._exact_native_topology(scratch,context,prepared,native,dual.ISSUER_ONLY,observed,inventory)
        _no_preliminary_material(s.work)
        stage="read_dual_terminal"
        return dual.DualTopologyObservation(dual.ISSUER_ONLY,after,observed,prepared.resource.token,inventory)
    except Exception:
        adapter._diagnostic_native_failure(stage,started_ns);raise

def publish_evidence_native_public_locator(*,s,binding,scratch,runtime,context,prepared,native):
    """Observe actual fresh issuer once, then publish exact public locator.

    The returned comparison target is not authority. Controller and child
    still perform separate actual reads before and after their exact exchange.
    """
    gate();first=observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
    need(type(first) is dual.DualTopologyObservation and first.stage==dual.ISSUER_ONLY and first.execution_authorized is False)
    n=prepared.resource;work=Path("/tmp")/("smarton-product-native-"+n.token);a=work.lstat();f=first.native
    need(n.work==work and work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    meta=dict(purpose=locator.PURPOSE,binding_sha=binding.digest,scratch_sha=binding.record()["scratch_identity_commitment_sha"],
        phase1_commitment=first.original.commitment,retirement_sha=context.phase1.retirement_sha,original_deadline_us=first.original.deadline_us,
        native_token=n.token,native_work_dev=a.st_dev,native_work_ino=a.st_ino,operator_policy_sha=f.operator_policy_sha,approval_sha=f.approval.digest,
        native_key_policy_sha=f.native_key_policy_sha,reviewer_ui_ca_sha=f.reviewer_ui_ca_sha,reviewer_ui_cert_sha=f.reviewer_ui_cert_sha,execution_authorized=False)
    raw=canonical(meta);locator.parse_metadata(raw,binding_sha=binding.digest,scratch_sha=meta["scratch_sha"],phase1_commitment=first.original.commitment,
        retirement_sha=meta["retirement_sha"],original_deadline_us=first.original.deadline_us,now=int(time.time()))
    need(_current(s,binding,scratch,runtime,context)==first.original)
    write(s.work/locator.LOCATOR_NAME,raw);need(protected_read(s.work/locator.LOCATOR_NAME,8192)==raw)
    return first

def _child_inventory(token):
    gate();expected=dual._expected_resources(token,dual.ISSUER_ONLY);need(dual._label_inventory(token)==expected)
    facts=[]
    for kind,name in sorted(expected):
        item=owned(kind,name,token);identity=item["Name"] if kind=="volume" else item["Id"]
        need(type(identity) is str and bool(identity));facts.append((kind,name,identity))
    need(dual._label_inventory(token)==expected)
    return tuple(facts)

def observe_fresh_issuer_only_independently(work_fd,retired,old_live):
    """Fixed child internal API on independently captured old/current facts."""
    gate()
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin,_set_child_hold_checkpoint
    _set_child_hold_checkpoint(10)
    require_fresh_evidence_child_origin(stages=(3,),work_fd=work_fd)
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as release
    from tests.deploy.current115_product_test_phase2_old_native_live_observer import OldNativeLivePublicObservation
    need(type(retired) is release.ChildRetirementObservation and retired.execution_authorized is False and
        type(old_live) is OldNativeLivePublicObservation and old_live.execution_authorized is False and old_live.old_secret_material_equality_proved is False)
    _set_child_hold_checkpoint(11)
    current=release.verify_child_current_again(work_fd,retired);need(current==retired)
    _set_child_hold_checkpoint(12)
    hist=current.history;old=hist.native_public
    need((old_live.approval_sha,old_live.dual_policy_sha,old_live.public_map_sha,old_live.public_spki,old_live.work_inode,old_live.resources)==
        (old.approval_sha,old.dual_policy_sha,old.public_map_sha,old.public_spki,old.work_inode,current.pre.native_resources))
    need((old_live.ui_network_id,old_live.issuer_id,old_live.issuer_image_id)==hist.native_locator[1:] and old_live.work_inode==current.pre.native_inode)
    _set_child_hold_checkpoint(13)
    b,sc,h,a=release._verified_scope(current.work,hist);_no_preliminary_material(current.work.path)
    lm=adapter._read_locator(work_fd,current);token=lm.record()["native_token"];need(token!=hist.native_locator[0])
    _set_child_hold_checkpoint(14)
    before=_child_inventory(token);_set_child_hold_checkpoint(15)
    fresh=adapter.observe_independent_issuer(work_fd,current)
    _set_child_hold_checkpoint(16)
    _distinct_public(fresh=fresh,old_approval_sha=old.approval_sha,old_dual_sha=old.dual_policy_sha,old_keys=old.public_spki,
        old_cluster=old_live.identity_db_cluster,old_ca=old_live.issuer_ca_sha,old_leaf=old_live.issuer_cert_sha,actors=b["actors"],tenant=b["tenant"],
        old_subs=(b["customer_external_sub"],b["reviewer_external_sub"]),deadline_us=current.phase1.deadline_us)
    _set_child_hold_checkpoint(17)
    prior={(k,n):v for k,n,v in current.pre.native_resources};new={(k,n):v for k,n,v in before}
    prefix="smarton-product-native-"+token
    need(not (set(prior)&set(new)) and (fresh.db_id,fresh.issuer_id,fresh.db_network_id,fresh.ui_network_id,fresh.identity_volume,fresh.issuer_image_id)==
        (new[("container",prefix+"-db")],new[("container",prefix+"-issuer")],new[("network",prefix+"-dbnet")],new[("network",prefix+"-uinet")],
         new[("volume",prefix+"-identity")],new[("image",prefix+"-issuer:review")]))
    old_ids={v for k,n,v in current.pre.native_resources if k in ("container","network","volume")}|{v for n,v in current.pre.old_business_containers}
    live_ids={fresh.db_id,fresh.issuer_id,fresh.db_network_id,fresh.ui_network_id,fresh.identity_volume}
    need(len(live_ids)==5 and not live_ids&(old_ids|{sc["target_container_id"],sc["source_container_id"],sc["network_id"],sc["target_volume"],sc["source_volume"]}))
    need(fresh.approval.record()["identity_db_cluster"]!=sc["cluster_identifier"])
    business=IPv4Network(sc["private_cidr"],strict=True);db=IPv4Network(fresh.db_cidr,strict=True);ui=IPv4Network(fresh.ui_cidr,strict=True)
    need(not business.overlaps(db) and not business.overlaps(ui) and not db.overlaps(ui))
    _set_child_hold_checkpoint(18)
    after=release.verify_child_current_again(work_fd,retired)
    need(after==current and adapter._read_locator(work_fd,after)==lm and _child_inventory(token)==before)
    _no_preliminary_material(after.work.path)
    _set_child_hold_checkpoint(19)
    return fresh

def observe_after_issuer_only_cleanup(*,s,binding,scratch,runtime,context,prepared,last):
    """Exact issuer-only resources absent and original current, no LIVE gate."""
    gate()
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _container_ids
    need(type(prepared) is host.PreparedImages and type(prepared.resource) is host.Supervisor and type(last) is dual.DualTopologyObservation and
        last.execution_authorized is False and last.stage==dual.ISSUER_ONLY and last.original==context.phase1.phase1)
    n=prepared.resource;need(n.token==last.identity_token and set((k,p) for k,p,_ in last.resources)==dual._expected_resources(n.token,dual.ISSUER_ONLY))
    need(n.work==Path("/tmp")/n.prefix and n.browser_dir==Path("/tmp")/(n.prefix+"-browser") and not n.reserved and not n.work_created and
        not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir) and n.browser is None and not n.browser_created)
    need(not dual._label_inventory(n.token) and all(inspect_resource(k,p) is None for k,p,_ in last.resources) and
        inspect_resource("container",n.prefix+"-reviewer") is None and not (_container_ids()&{v for k,p,v in last.resources if k=="container"}))
    _no_preliminary_material(s.work)
    after=_current(s,binding,scratch,runtime,context)
    need(after==last.original and _current(s,binding,scratch,runtime,context)==after and not dual._label_inventory(n.token))
    return after

def run_fresh_issuer_only(*,s,binding,scratch,runtime,context,prepared,controller,check):
    """Fixed evidence-only route, no signer or reviewer app/consent."""
    gate()
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FreshEvidenceController,advance_fresh_evidence_issuer,retire_fresh_evidence_child,verify_fresh_evidence_child_absent
    need(type(controller) is FreshEvidenceController and callable(check) and type(prepared) is host.PreparedImages)
    native=None;last=None;started_ns=time.monotonic_ns();stage="wrapper_current"
    try:
        _current(s,binding,scratch,runtime,context);_no_preliminary_material(s.work)
        stage="wrapper_native_start"
        native=adapter._fresh_native(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,controller=controller)
        stage="wrapper_public_locator"
        last=publish_evidence_native_public_locator(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
        # Fixed controller independently observes actual issuer before and
        # after exact child receipt/EOF/exit, comparing both to last. Its
        # post-child read is the final actual observation before cleanup;
        # do not repeat that identical full read again in the wrapper.
        stage="wrapper_child_advance"
        need(advance_fresh_evidence_issuer(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,expected_observation=last) is None)
    except Exception:
        adapter._diagnostic_native_failure(stage,started_ns);raise
    finally:
        # A reaping failure must preserve all owned native state. Neither
        # deletion nor clearing may occur until the exact child and process
        # registry establish absence; the outer owner applies the same barrier.
        retire_fresh_evidence_child(controller)
        need(controller.process.poll() is not None and verify_fresh_evidence_child_absent(s.work) is True)
        try:retire_evidence_images(prepared)
        finally:
            if type(native) is dict:native.clear()
    check("actual_phase2_evidence_independent_fresh_native_issuer_db_jwks",True)
    need(observe_after_issuer_only_cleanup(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,last=last)==context.phase1.phase1)
    check("actual_phase2_evidence_fresh_native_cleanup_original_current",True)
