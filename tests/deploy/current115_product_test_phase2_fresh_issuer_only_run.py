"""Dormant independent fresh issuer-only evidence route.

Separate from the full identity preliminary path. No reviewer container,
browser, signing, stopped-app, MFA, A01, role, consent or provider action.
No preliminary signing intent or material accepted. Actual gates CLOSED.
"""
from pathlib import Path
from ipaddress import IPv4Network
import os,stat,time
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,need,canonical,digest
from tests.deploy import current115_product_test_post_start_a01_native_host as host
from tests.deploy import current115_product_test_post_start_a01_native_observer as native_obs
from tests.deploy import current115_product_test_post_start_a01_native_locator as locator
from tests.deploy import current115_product_test_phase2_dual_topology_observer as dual
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext
from tests.deploy.current115_product_test_native_scratch import protected_read,write,owned,inspect_resource

REVIEWED_FRESH_ISSUER_ONLY_PINS=()
EVIDENCE_ENV="SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY"

def gate():
    # Distinct future graph, defaults closed. The common native issuer-only
    # recipe/readers remain hard HOLD pending exact evidence-specific pins;
    # do not enable the full preliminary/stopped/MFA public route.
    need(False)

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
    prepared=host.prepare_images();need(type(prepared) is host.PreparedImages and type(prepared.resource) is host.Supervisor)
    try:
        n=prepared.resource
        expected={("image",prepared.issuer_image),("image",prepared.reviewer_image)}
        need(n.work_created is True and set(n.reserved)==expected and len(n.reserved)==2 and dual._label_inventory(n.token)==expected)
        need(not any(n.work.iterdir()) and not os.path.lexists(n.browser_dir))
        return prepared
    except Exception:
        host.cleanup(prepared,browser=None,browser_dir=None);raise

def retire_evidence_images(prepared):
    # Expiry-independent exact ownership cleanup, not evidence of issuance.
    gate();need(type(prepared) is host.PreparedImages and type(prepared.resource) is host.Supervisor)
    host.cleanup(prepared,browser=None,browser_dir=None)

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
    gate();first=_current(s,binding,scratch,runtime,context)
    _no_preliminary_material(s.work)
    inventory=dual._prepared_inventory(prepared,native,dual.ISSUER_ONLY)
    observed=native_obs.observe_preliminary_issuer(native)
    dual._exact_native_topology(scratch,context,prepared,native,dual.ISSUER_ONLY,observed,inventory)
    old=context.old_identity;need(type(old) is NativePrecursorApproval)
    a=old.record();b=binding.record()
    need(old.digest==b["identity_approval_sha"] and (a["actors"],a["tenant"],a["customer_external_sub"],a["reviewer_external_sub"])==
        (b["actors"],b["tenant"],b["customer_external_sub"],b["reviewer_external_sub"]))
    _distinct_public(fresh=observed,old_approval_sha=old.digest,old_dual_sha=b["native_key_policy_sha"],old_keys=context.facts.old_key_fingerprints,
        old_cluster=a["identity_db_cluster"],old_ca=a["issuer_ca_sha"],old_leaf=a["issuer_cert_sha"],actors=b["actors"],tenant=b["tenant"],
        old_subs=(b["customer_external_sub"],b["reviewer_external_sub"]),deadline_us=first.deadline_us)
    need(observed.approval.record()["identity_db_cluster"]!=scratch["cluster_identifier"])
    after=_current(s,binding,scratch,runtime,context);need(after==first and dual._prepared_inventory(prepared,native,dual.ISSUER_ONLY)==inventory)
    dual._exact_native_topology(scratch,context,prepared,native,dual.ISSUER_ONLY,observed,inventory)
    _no_preliminary_material(s.work)
    return dual.DualTopologyObservation(dual.ISSUER_ONLY,after,observed,prepared.resource.token,inventory)

def publish_evidence_native_public_locator(*,s,binding,scratch,runtime,context,prepared,native,observed):
    """Separate fixed publication using existing exact public locator format."""
    gate();first=observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
    need(type(observed) is dual.DualTopologyObservation and first==observed and observed.execution_authorized is False)
    n=prepared.resource;work=Path("/tmp")/("smarton-product-native-"+n.token);a=work.lstat();f=observed.native
    need(n.work==work and work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    meta=dict(purpose=locator.PURPOSE,binding_sha=binding.digest,scratch_sha=binding.record()["scratch_identity_commitment_sha"],
        phase1_commitment=first.original.commitment,retirement_sha=context.phase1.retirement_sha,original_deadline_us=first.original.deadline_us,
        native_token=n.token,native_work_dev=a.st_dev,native_work_ino=a.st_ino,operator_policy_sha=f.operator_policy_sha,approval_sha=f.approval.digest,
        native_key_policy_sha=f.native_key_policy_sha,reviewer_ui_ca_sha=f.reviewer_ui_ca_sha,reviewer_ui_cert_sha=f.reviewer_ui_cert_sha,execution_authorized=False)
    raw=canonical(meta);locator.parse_metadata(raw,binding_sha=binding.digest,scratch_sha=meta["scratch_sha"],phase1_commitment=first.original.commitment,
        retirement_sha=meta["retirement_sha"],original_deadline_us=first.original.deadline_us,now=int(time.time()))
    need(_current(s,binding,scratch,runtime,context)==first.original)
    write(s.work/locator.LOCATOR_NAME,raw);need(protected_read(s.work/locator.LOCATOR_NAME,8192)==raw)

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
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as release
    from tests.deploy.current115_product_test_phase2_old_native_live_observer import OldNativeLivePublicObservation
    need(type(retired) is release.ChildRetirementObservation and retired.execution_authorized is False and
        type(old_live) is OldNativeLivePublicObservation and old_live.execution_authorized is False and old_live.old_secret_material_equality_proved is False)
    current=release.verify_child_current_again(work_fd,retired);need(current==retired)
    hist=current.history;old=hist.native_public
    need((old_live.approval_sha,old_live.dual_policy_sha,old_live.public_map_sha,old_live.public_spki,old_live.work_inode,old_live.resources)==
        (old.approval_sha,old.dual_policy_sha,old.public_map_sha,old.public_spki,old.work_inode,current.pre.native_resources))
    need((old_live.ui_network_id,old_live.issuer_id,old_live.issuer_image_id)==hist.native_locator[1:] and old_live.work_inode==current.pre.native_inode)
    b,sc,h,a=release._verified_scope(current.work,hist);_no_preliminary_material(current.work.path)
    lm=locator._read_locator(work_fd,current);token=lm.record()["native_token"];need(token!=hist.native_locator[0])
    before=_child_inventory(token);fresh=locator.observe_independent_issuer(work_fd,current)
    _distinct_public(fresh=fresh,old_approval_sha=old.approval_sha,old_dual_sha=old.dual_policy_sha,old_keys=old.public_spki,
        old_cluster=old_live.identity_db_cluster,old_ca=old_live.issuer_ca_sha,old_leaf=old_live.issuer_cert_sha,actors=b["actors"],tenant=b["tenant"],
        old_subs=(b["customer_external_sub"],b["reviewer_external_sub"]),deadline_us=current.phase1.deadline_us)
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
    after=release.verify_child_current_again(work_fd,retired)
    need(after==current and locator._read_locator(work_fd,after)==lm and _child_inventory(token)==before)
    _no_preliminary_material(after.work.path)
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
    native=None;last=None
    try:
        _current(s,binding,scratch,runtime,context);_no_preliminary_material(s.work)
        native=host._fresh_native(prepared,binding,context.phase1)
        last=observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
        publish_evidence_native_public_locator(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native,observed=last)
        # Fixed controller independently observes fresh actual issuer, then
        # checks terminal receipt/EOF/exit. No caller facts/returned hashes.
        need(advance_fresh_evidence_issuer(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native) is None)
        need(observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)==last)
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
