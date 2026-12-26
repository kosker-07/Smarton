"""Dormant fixed dual-topology read-only observations, never identity authority.

Original retired business runtime is independently verified before and after
each actual native metadata observer. No network writes, issuer creation,
reviewer start/login, custody issuance, role, claim, lock, or A01 admission.
Native observer is separately HARD HOLD until independently reviewed.
"""
from dataclasses import dataclass
from hashlib import sha1
from ipaddress import IPv4Network
from pathlib import Path
import os,re
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_retired_identity_only_current,gate as preliminary_gate
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_native_scratch import LABEL,cmd,owned,inspect_resource,exact_network,no_ports

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_DUAL_TOPOLOGY_OBSERVER_PINS=()
DUAL_ENV="SMARTON_PRODUCT_TEST_PHASE2_DUAL_TOPOLOGY_READONLY"
ISSUER_ONLY="ISSUER_ONLY"
STOPPED="STOPPED_REVIEWER"
LIVE="LIVE_REVIEWER_TRANSPORT"
STAGES=frozenset((ISSUER_ONLY,STOPPED,LIVE))

def need(ok):
    if ok is not True:raise ValueError("phase2 dual-topology read-only HOLD")
def gate():
    preliminary_gate()
    need(os.getenv(DUAL_ENV)=="yes" and bool(REVIEWED_DUAL_TOPOLOGY_OBSERVER_PINS))
    required={"tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","tests/deploy/current115_product_test_post_start_a01_native_observer.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_phase1_retired_revalidation.py","tests/deploy/current115_product_test_post_start_a01.py","tests/deploy/current115_product_test_post_start_a01_identity_custody.py"}
    need(required.issubset({p for p,_ in REVIEWED_DUAL_TOPOLOGY_OBSERVER_PINS}))
    for path,want in REVIEWED_DUAL_TOPOLOGY_OBSERVER_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def _expected_resources(token,stage):
    need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None and stage in STAGES)
    prefix="smarton-product-native-"+token
    result={("image",prefix+"-issuer:review"),("image",prefix+"-app:review"),
        ("network",prefix+"-dbnet"),("network",prefix+"-uinet"),("volume",prefix+"-identity"),
        ("container",prefix+"-db"),("container",prefix+"-issuer")}
    if stage!=ISSUER_ONLY:result.add(("container",prefix+"-reviewer"))
    return frozenset(result)

def _label_inventory(token):
    """Actual fixed read-only Docker label inventory, not reserved-list trust."""
    need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    selector="label="+LABEL+"="+token
    specs=(("container",("container","ls","--all"),"{{.Names}}"),
           ("image",("image","ls","--all"),"{{.Repository}}:{{.Tag}}"),
           ("network",("network","ls"),"{{.Name}}"),
           ("volume",("volume","ls"),"{{.Name}}"))
    result=[]
    for kind,verb,fmt in specs:
        raw=cmd("docker",*verb,"--filter",selector,"--format",fmt).decode("ascii")
        names=raw.splitlines();need(len(names)==len(set(names)) and all(re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{1,127}",n) is not None for n in names))
        result.extend((kind,name) for name in names)
    need(len(result)==len(set(result)))
    return frozenset(result)

def _prepared_inventory(prepared,native,stage):
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,Supervisor
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor and type(native) is dict and native["prepared"] is prepared)
    n=prepared.resource;need(n.prefix=="smarton-product-native-"+n.token and n.work==Path("/tmp")/n.prefix and n.work_created is True)
    need(prepared.issuer_image==n.prefix+"-issuer:review" and prepared.reviewer_image==n.prefix+"-app:review")
    expected=_expected_resources(n.token,stage)
    need(set(n.reserved)==expected and len(n.reserved)==len(expected) and _label_inventory(n.token)==expected)
    facts=[]
    for kind,name in sorted(expected):
        item=owned(kind,name,n.token);identity=item["Name"] if kind=="volume" else item["Id"]
        if kind=="volume":need(identity==name)
        elif kind=="image":need(re.fullmatch(r"sha256:[a-f0-9]{64}",identity) is not None)
        else:need(re.fullmatch(r"[a-f0-9]{64}",identity) is not None)
        facts.append((kind,name,identity))
    ids={(k,n):v for k,n,v in facts}
    need(ids[("image",prepared.issuer_image)]==prepared.issuer_image_id and ids[("image",prepared.reviewer_image)]==prepared.reviewer_image_id and prepared.issuer_image_id!=prepared.reviewer_image_id)
    return tuple(facts)

def _exact_native_topology(scratch,context,prepared,native,stage,observation,inventory):
    from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation,StoppedReviewerObservation,LiveReviewerTransportObservation
    need(type(context) is RetiredIdentityOnlyContext and context.execution_authorized is False)
    expected_type={ISSUER_ONLY:NativeIssuerObservation,STOPPED:StoppedReviewerObservation,LIVE:LiveReviewerTransportObservation}[stage]
    need(type(observation) is expected_type and observation.execution_authorized is False)
    issuer=observation if stage==ISSUER_ONLY else observation.issuer
    need(type(issuer) is NativeIssuerObservation and issuer.execution_authorized is False)
    n=prepared.resource;prefix=n.prefix;by={(k,p):v for k,p,v in inventory}
    need(set(by)==_expected_resources(n.token,stage) and len(by)==len(inventory))
    dbnet=prefix+"-dbnet";uinet=prefix+"-uinet";db=prefix+"-db";issuer_name=prefix+"-issuer";reviewer=prefix+"-reviewer"
    need((issuer.db_id,issuer.issuer_id,issuer.db_network_id,issuer.ui_network_id,issuer.identity_volume)==(by[("container",db)],by[("container",issuer_name)],by[("network",dbnet)],by[("network",uinet)],by[("volume",prefix+"-identity")]))
    need(issuer.issuer_image_id==prepared.issuer_image_id and native["ui_network"]==uinet and native["ui_network_id"]==issuer.ui_network_id)
    business=IPv4Network(scratch["private_cidr"],strict=True);dnet=IPv4Network(issuer.db_cidr,strict=True);unet=IPv4Network(issuer.ui_cidr,strict=True)
    need(not business.overlaps(dnet) and not business.overlaps(unet) and not dnet.overlaps(unet) and len({scratch["network_id"],issuer.db_network_id,issuer.ui_network_id})==3)
    need((issuer.db_ip,issuer.issuer_db_ip,issuer.issuer_ip,issuer.reviewer_ip)==(str(dnet.network_address+10),str(dnet.network_address+11),str(unet.network_address+10),str(unet.network_address+12)))
    a=issuer.approval.record()
    need((a["db_cidr"],a["ui_cidr"],a["db_ip"],a["issuer_db_ip"],a["issuer_ui_ip"],a["app_ui_ip"])==(issuer.db_cidr,issuer.ui_cidr,issuer.db_ip,issuer.issuer_db_ip,issuer.issuer_ip,str(unet.network_address+11)))
    need(issuer.identity_volume!=scratch["target_volume"] and issuer.identity_volume!=scratch["source_volume"])
    native_ids={v for k,_,v in inventory if k=="container"}
    need(len(native_ids)==(2 if stage==ISSUER_ONLY else 3) and not native_ids&({scratch["target_container_id"],scratch["source_container_id"]}|set(context.facts.old_container_ids)))
    need(not set(by)&set(context.facts.old_resources))
    exact_network(dbnet,issuer.db_network_id,n.token,issuer.db_cidr,{db:issuer.db_ip,issuer_name:issuer.issuer_db_ip})
    expected_ui={issuer_name:issuer.issuer_ip}
    if stage==LIVE:expected_ui[reviewer]=issuer.reviewer_ip
    exact_network(uinet,issuer.ui_network_id,n.token,issuer.ui_cidr,expected_ui)
    db_item=owned("container",db,n.token);issuer_item=owned("container",issuer_name,n.token)
    for item in (db_item,issuer_item):no_ports(item);need(item["State"]["Running"] is True)
    need(db_item["Id"]==issuer.db_id and issuer_item["Id"]==issuer.issuer_id and set(db_item["NetworkSettings"]["Networks"])=={dbnet} and set(issuer_item["NetworkSettings"]["Networks"])=={dbnet,uinet})
    need(any(x["Type"]=="volume" and x["Name"]==issuer.identity_volume and x["Destination"]=="/var/lib/postgresql/data" for x in db_item["Mounts"]))
    if stage!=ISSUER_ONLY:
        item=owned("container",reviewer,n.token);no_ports(item)
        need(item["Id"]==observation.app_id==by[("container",reviewer)] and item["Image"]==observation.app_image_id==prepared.reviewer_image_id and item["HostConfig"]["NetworkMode"]==uinet)
        nets=item["NetworkSettings"]["Networks"];need(type(nets) is dict and set(nets)=={uinet})
        if stage==STOPPED:
            need(item["State"]["Running"] is False and nets[uinet]["IPAMConfig"]["IPv4Address"]==issuer.reviewer_ip and not nets[uinet]["IPAddress"] and not nets[uinet]["EndpointID"])
        else:need(item["State"]["Running"] is True and nets[uinet]["IPAddress"]==issuer.reviewer_ip)
    return issuer

@dataclass(frozen=True,slots=True,repr=False)
class DualTopologyObservation:
    stage:str
    original:PhaseOne
    native:object
    identity_token:str
    resources:tuple
    execution_authorized:bool=False

def _finish(s,binding,scratch,runtime,context,prepared,native,stage,first,initial_inventory,observation):
    need(type(first) is PhaseOne and first.execution_authorized is False)
    inventory=_prepared_inventory(prepared,native,stage);need(inventory==initial_inventory)
    _exact_native_topology(scratch,context,prepared,native,stage,observation,inventory)
    after=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    need(after==first and after.execution_authorized is False and _prepared_inventory(prepared,native,stage)==inventory)
    _exact_native_topology(scratch,context,prepared,native,stage,observation,inventory)
    return DualTopologyObservation(stage,after,observation,prepared.resource.token,inventory)

def observe_dual_issuer_only(*,s,binding,scratch,runtime,context,prepared,native):
    gate();first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,ISSUER_ONLY)
    from tests.deploy.current115_product_test_post_start_a01_native_observer import observe_preliminary_issuer
    observation=observe_preliminary_issuer(native)
    return _finish(s,binding,scratch,runtime,context,prepared,native,ISSUER_ONLY,first,inventory,observation)

def observe_dual_stopped_reviewer(*,s,binding,scratch,runtime,context,prepared,native,dir,state,identity_public_sha,identity_instruction_sha):
    gate();first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,STOPPED)
    from tests.deploy.current115_product_test_post_start_a01_native_observer import observe_stopped_reviewer
    observation=observe_stopped_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha)
    return _finish(s,binding,scratch,runtime,context,prepared,native,STOPPED,first,inventory,observation)

def observe_dual_live_transport(*,s,binding,scratch,runtime,context,prepared,native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id):
    gate();first=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    inventory=_prepared_inventory(prepared,native,LIVE)
    from tests.deploy.current115_product_test_post_start_a01_native_observer import observe_live_reviewer_transport
    observation=observe_live_reviewer_transport(native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id)
    return _finish(s,binding,scratch,runtime,context,prepared,native,LIVE,first,inventory,observation)

def observe_after_identity_cleanup(*,s,binding,scratch,runtime,context,prepared,last):
    """Actual absence after independent cleanup; no assertion of MFA/issuance."""
    gate()
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,Supervisor
    from tests.deploy.current115_product_test_post_start_a01_identity_custody import CUSTODY
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _container_ids
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor and type(last) is DualTopologyObservation and last.execution_authorized is False and last.stage==LIVE and last.original==context.phase1.phase1)
    n=prepared.resource
    need(n.token==last.identity_token and set((k,p) for k,p,_ in last.resources)==_expected_resources(n.token,LIVE))
    need(n.work==Path("/tmp")/n.prefix and n.browser_dir==Path("/tmp")/(n.prefix+"-browser") and not n.reserved and not n.work_created and not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir))
    need(not os.path.lexists(CUSTODY) and not _label_inventory(n.token) and all(inspect_resource(k,p) is None for k,p,_ in last.resources))
    need(not (_container_ids()&{v for k,p,v in last.resources if k=="container"}))
    after=verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    need(after==last.original and after.execution_authorized is False)
    # Independent preliminary custody owner/retirement observer still
    # separately pending. Absence alone is not evidence of its issuance.
    need(False)
