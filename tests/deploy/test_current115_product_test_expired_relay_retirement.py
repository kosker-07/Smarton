"""Actual stopped owned peer with expired protected projection.
Closed image never starts a relay in this test (source pins empty). Validate
actual Docker stopped identity/mount/static IP only for restrictive retirement,
not admission. Actual PG restoration is covered in standalone phase test.
"""
import json,os,secrets,subprocess,tempfile,time,unittest
from pathlib import Path
from tests.deploy import current115_product_test_continued_phase_host as h
from tests.deploy import current115_product_test_private_phase_relay as r
from tests.deploy.current115_product_test_native_scratch import network_pairs
IMAGE="smarton-retired-relay-closed:review"
LABEL="smarton.scratch.expired-relay-test"
def cmd(*args,timeout=15):
    q=subprocess.run(args,capture_output=True,timeout=timeout)
    if q.returncode!=0:raise RuntimeError("isolated expired relay fixture refused")
    return q.stdout
class Cases(unittest.TestCase):
    def test_actual_expired_stopped_relay_owned_retirement_only(self):
        self.assertEqual(os.geteuid(),0);token=secrets.token_hex(6);net,_=network_pairs();network="smarton-expired-relay-net-"+token;name="smarton-expired-relay-"+token
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);root.chmod(0o755);p=root/"start-relay";p.mkdir(mode=0o750);os.chown(p,0,65534)
            v=dict(purpose=r.PURPOSE,phase="START",scratch_token=token,binding_sha="1"*64,scratch_sha="2"*64,native_approval_sha="3"*64,owner_permission_sha="4"*64,network_cidr=str(net),peer_ip=str(net.network_address+5),db_ip=str(net.network_address+2),gateway_ip=str(net.network_address+1),client_ca_sha="5"*64,server_ca_sha="6"*64,expires_at=int(time.time())-1,port=5432,fixture_only=True,admin_authorized=False,provider_authorized=False,receipt_authorized=False,transport_authorized=False)
            raw=r.canonical(v);projection=p/"projection.json";projection.write_bytes(raw);os.chown(projection,0,65534);projection.chmod(0o440)
            with self.assertRaises(Exception):r.parse_projection(raw,expected_sha=r.sha(raw),now=int(time.time()))
            ncreated=False
            try:
                cmd("docker","network","create","--internal","--subnet",str(net),"--label",LABEL+"="+token,network);ncreated=True
                ident=cmd("docker","create","--name",name,"--label",LABEL+"="+token,"--network",network,"--ip",v["peer_ip"],"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--mount","type=bind,source="+str(p)+",target=/run/smarton-product-test-private-phase-relay,readonly",IMAGE,r.sha(raw)).decode().strip()
                result=subprocess.run(["docker","start","-a",ident],capture_output=True,timeout=10);self.assertEqual(result.returncode,78)
                peer=json.loads(cmd("docker","inspect",ident))[0];self.assertEqual(peer["Config"]["Labels"][LABEL],token);self.assertEqual(peer["State"]["Running"],False)
                expected={"container_id":ident,"image_id":peer["Image"],"ip":v["peer_ip"],"projection_sha":r.sha(raw)}
                with self.assertRaises(Exception):h._relay_peer(peer,expected,network,retirement=False)
                self.assertIs(h._relay_peer(peer,expected,network,retirement=True),False)
                with self.assertRaises(Exception):h._relay_peer(peer,expected|{"ip":v["db_ip"]},network,retirement=True)
                with self.assertRaises(Exception):h._relay_peer(peer,expected|{"image_id":"sha256:"+"0"*64},network,retirement=True)
                projection.chmod(0o640);projection.write_bytes(b"changed");projection.chmod(0o440)
                with self.assertRaises(Exception):h._relay_peer(peer,expected,network,retirement=True)
                print("ACTUAL_EXPIRED_STOPPED_OWNED_RELAY_RETIREMENT_ONLY",flush=True)
            finally:
                found=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5)
                if found.returncode==0:
                    meta=json.loads(found.stdout)[0];self.assertEqual(meta["Config"]["Labels"][LABEL],token);cmd("docker","rm","-f","-v",meta["Id"])
                else:self.assertIn(b"No such",found.stderr)
                if ncreated:
                    meta=json.loads(cmd("docker","network","inspect",network))[0];self.assertEqual(meta["Labels"][LABEL],token);cmd("docker","network","rm",network)
                print("ACTUAL_EXPIRED_RELAY_OWNED_CLEANUP_TRUE",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
