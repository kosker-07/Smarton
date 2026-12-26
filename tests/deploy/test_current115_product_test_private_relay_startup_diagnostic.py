"""Standalone exact relay package diagnostics; no business DB or authority.
Build private isolated test image from reviewed relay source and fixed manifest
pin only. No data transport, real credentials, provider or released service.
"""
import json,os,re,secrets,shutil,stat,subprocess,tempfile,time,unittest
from hashlib import sha1
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_phase_host as host
from tests.deploy import current115_product_test_private_phase_relay as relay
from tests.deploy.current115_product_test_native_scratch import mkdir,write,mount,network_pairs,inspect_resource,remove_labeled,no_ports
ROOT=Path(__file__).resolve().parents[2]
LABEL="smarton.scratch.private-relay-package-startup"
MANIFEST=relay.MANIFEST_PATH
SOURCE="tests/deploy/current115_product_test_private_phase_relay.py"
DOCKERFILE="deploy/smarton/customer-current115-product-test-private-phase-relay/Dockerfile"
def cmd(*args,timeout=30):
    p=subprocess.run(args,capture_output=True,timeout=timeout)
    if p.returncode!=0:raise RuntimeError("isolated relay package command HOLD")
    return p.stdout
def relay_log(name):
    p=subprocess.run(["docker","logs",name],capture_output=True,timeout=10)
    if p.returncode!=0:raise RuntimeError("isolated relay log HOLD")
    return p.stdout+p.stderr
def blob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
class Cases(unittest.TestCase):
    def test_fixed_diagnostics_no_raw_or_reuse(self):
        self.assertEqual(host.REVIEWED_PHASE_HOST_PINS,())
        self.assertEqual(relay.REVIEWED_PRIVATE_RELAY_PINS,())
        self.assertIsNone(host.consume_live_host_diagnostic())
        def reject(*args,**kw):
            host._live_host_peer("start");host._live_host_mark("host_relay_projection");raise ValueError("test private sentinel")
        with patch.object(host,"_verify_live_host",side_effect=reject):
            with self.assertRaises(ValueError):host.verify_live_host(None,None,None,None)
            self.assertEqual(host.consume_live_host_diagnostic(),{"stage":"host_relay_projection","category":"value_error","peer":"start"})
            self.assertIsNone(host.consume_live_host_diagnostic())
        for v in (None,{"stage":"bad","category":"value_error","peer":"start"},{"stage":"host_gate","category":"raw","peer":None},{"stage":"host_gate","category":"value_error","peer":"bad"}):self.assertFalse(host.validate_live_host_diagnostic(v))
        self.assertEqual(relay.parse_relay_hold(b"PRODUCT_TEST_PRIVATE_RELAY_HOLD projection_policy value_error\n"),{"stage":"projection_policy","category":"value_error"})
        for raw in (b"bad",b"PRODUCT_TEST_PRIVATE_RELAY_HOLD projection_policy raw\n",b"PRODUCT_TEST_PRIVATE_RELAY_HOLD projection_policy value_error\nother",b"x"*161):self.assertIsNone(relay.parse_relay_hold(raw))
    def test_actual_private_relay_entry_and_expiry_without_target(self):
        self.assertTrue(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRIVATE_RELAY_PACKAGE_DISPOSABLE_ONLY")=="yes")
        src=(ROOT/SOURCE).read_bytes();profile=(ROOT/MANIFEST).read_bytes();self.assertEqual(relay.REVIEWED_PRIVATE_RELAY_PINS,());relay.reviewed_profile()
        marker=b"REVIEWED_PRIVATE_RELAY_PINS=()";self.assertEqual(src.count(marker),1)
        active=src.replace(marker,('REVIEWED_PRIVATE_RELAY_PINS=(("'+MANIFEST+'","'+blob(profile)+'"),)').encode("ascii"))
        token=secrets.token_hex(6);prefix="smarton-private-relay-startup-"+token;net=prefix+"-network";image=prefix+":review";names=[prefix+"-good",prefix+"-bad",prefix+"-rw"]
        reserved=[]
        with tempfile.TemporaryDirectory(prefix="smarton-relay-package-") as td:
            root=Path(td);root.chmod(0o700)
            for path,raw in ((SOURCE,active),(MANIFEST,profile),(DOCKERFILE,(ROOT/DOCKERFILE).read_bytes())):
                out=root/path;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(raw)
            try:
                self.assertIsNone(inspect_resource("image",image));reserved.append(("image",image))
                cmd("docker","build","-q","--pull=false","--label",LABEL+"="+token,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE=smarton-host-customer-reader:review","-f",str(root/DOCKERFILE),"-t",image,str(root),timeout=120)
                self.assertIsNone(inspect_resource("network",net));reserved.append(("network",net))
                cidr,_=network_pairs();gw=str(cidr.network_address+1);db=str(cidr.network_address+2);ip=str(cidr.network_address+3)
                cmd("docker","network","create","--internal","--subnet",str(cidr),"--gateway",gw,"--label",LABEL+"="+token,net)
                n=inspect_resource("network",net);self.assertTrue(n["Internal"]);self.assertEqual(n["Labels"][LABEL],token)
                cfg=n["IPAM"]["Config"];shape=type(cfg) is list and len(cfg)==1 and type(cfg[0]) is dict
                self.assertTrue(shape)
                exact=cfg==[{"Subnet":str(cidr),"Gateway":gw}]
                optional=set(cfg[0])-{"Subnet","Gateway"}
                print(json.dumps({"actual_isolated_relay_network_ipam":True,"exact_two_fields":exact,"has_gateway":"Gateway" in cfg[0],"gateway_match":cfg[0].get("Gateway")==gw,"has_optional_iprange":"IPRange" in optional,"has_optional_aux":"AuxiliaryAddresses" in optional},sort_keys=True),flush=True)
                self.assertTrue(exact)
                self.assertEqual(n["Driver"],"bridge")
                self.assertTrue(re.fullmatch(r"[a-f0-9]{64}",n["Id"]) is not None and not (n.get("Options") or {}).get("com.docker.network.bridge.name"))
                bridge="br-"+n["Id"][:12]
                addresses=json.loads(cmd("ip","-j","address","show","dev",bridge))
                self.assertTrue(type(addresses) is list and len(addresses)==1 and addresses[0]["ifname"]==bridge)
                v4=[(v.get("local"),v.get("prefixlen")) for v in addresses[0].get("addr_info",[]) if v.get("family")=="inet"]
                self.assertEqual(v4,[(gw,cidr.prefixlen)])
                print("ACTUAL_PRIVATE_RELAY_EXPLICIT_GATEWAY_AND_HOST_BRIDGE_MATCH",flush=True)
                def launch(name,until,*,bad=False,rw=False):
                    directory=mkdir(root/name,0o750,0,65534)
                    v=dict(purpose=relay.PURPOSE,phase="START",scratch_token=token,binding_sha="1"*64,scratch_sha="2"*64,native_approval_sha="3"*64,owner_permission_sha="4"*64,network_cidr=str(cidr),peer_ip=ip,db_ip=db,gateway_ip=gw,client_ca_sha="5"*64,server_ca_sha="6"*64,expires_at=until,port=5432,fixture_only=True,admin_authorized=False,provider_authorized=False,receipt_authorized=False,transport_authorized=False)
                    raw=relay.canonical(v);write(directory/"projection.json",raw,gid=65534,mode=0o440);sha=relay.sha(raw)
                    self.assertIsNone(inspect_resource("container",name));reserved.append(("container",name))
                    cmd("docker","run","-d","--name",name,"--label",LABEL+"="+token,"--network",net,"--ip",ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--read-only","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY=yes","--mount",mount(directory,"/run/smarton-product-test-private-phase-relay",not rw),image,"0"*64 if bad else sha)
                    return sha
                until=int(time.time())+20;sha=launch(names[0],until)
                endpoint=IPv4Address(ip).packed[::-1].hex().upper()+":1538"
                ready=False
                while time.time()<until-2:
                    r=inspect_resource("container",names[0]);self.assertIsNotNone(r);no_ports(r)
                    if r["State"]["Running"] is not True:break
                    raw=subprocess.run(["docker","exec","-u","65534:65534",names[0],"cat","/proc/net/tcp"],capture_output=True,timeout=3)
                    if raw.returncode==0 and any(x.split()[1:4:2]==[endpoint.encode(),b"0A"] for x in raw.stdout.splitlines()[1:]):
                        ready=True;break
                    time.sleep(.2)
                if not ready:
                    d=relay.parse_relay_hold(relay_log(names[0]))
                    print(json.dumps({"standalone_relay_readiness":False,"relay":d},sort_keys=True),flush=True)
                self.assertTrue(ready)
                r=inspect_resource("container",names[0]);self.assertEqual(r["Config"]["User"],"65534:65534");self.assertTrue(r["HostConfig"]["ReadonlyRootfs"]);self.assertEqual(r["Config"]["Cmd"],[sha])
                self.assertEqual(cmd("docker","exec","-u","65534:65534",names[0],"sha256sum","/run/smarton-product-test-private-phase-relay/projection.json").split()[0].decode("ascii"),sha)
                self.assertEqual(cmd("docker","wait",names[0],timeout=27).strip(),b"0")
                self.assertGreaterEqual(time.time(),until);self.assertFalse(inspect_resource("container",names[0])["State"]["Running"])
                self.assertEqual(relay_log(names[0]),b"")
                remove_labeled(cmd,"container",names[0],LABEL,token)
                for name,bad,rw,expected in ((names[1],True,False,"projection_policy"),(names[2],False,True,"mount_readonly")):
                    launch(name,int(time.time())+20,bad=bad,rw=rw)
                    self.assertEqual(cmd("docker","wait",name,timeout=5).strip(),b"78")
                    self.assertEqual(relay.parse_relay_hold(relay_log(name)),{"stage":expected,"category":"value_error"})
                    remove_labeled(cmd,"container",name,LABEL,token)
                print("ACTUAL_PRIVATE_RELAY_PACKAGE_LISTENER_EXPIRY_EXACT_REJECTION_NO_DB_NO_TRANSPORT",flush=True)
            finally:
                for kind,name in reversed(reserved):remove_labeled(cmd,kind,name,LABEL,token)
                self.assertTrue(all(inspect_resource(kind,name) is None for kind,name in reserved))
                print("ACTUAL_PRIVATE_RELAY_PACKAGE_OWNED_CLEANUP",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
