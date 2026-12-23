"""Deterministic inspect fixtures only; no Docker or external issuer."""
import copy
import importlib.util
from pathlib import Path
import unittest
P=Path(__file__).resolve().parents[2]/"deploy/smarton/verify-private-issuer-077.py"
s=importlib.util.spec_from_file_location("verify_issuer",P);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
ID="a"*64;IMAGE="sha256:"+"b"*64;EDGE="c"*64
ROOT=Path("/fixture");DEST="/run/owner-issuer/tls-key.pem";SOURCE="/fixture/identity-issuer/files/tls-key.pem"
class Checks(unittest.TestCase):
    def setUp(self):
        self.doc={"schema":1,"uid":65534,"gid":65534,"image":IMAGE,"mounts":[{"file":"tls-key.pem","destination":DEST,"readOnly":True}]}
        self.inv=m.validate_inventory(ROOT,self.doc,file_check=False)
        self.d={"Id":ID,"Image":IMAGE,"State":{"Running":True},"Config":{"User":"65534:65534"},
                "HostConfig":{"NetworkMode":m.EDGE,"PortBindings":{},"Privileged":False,"CapDrop":["ALL"],
                 "PidMode":"","IpcMode":"private","ReadonlyRootfs":True,"SecurityOpt":["no-new-privileges"],
                 "Tmpfs":{"/tmp":"mode=1777"}},
                "NetworkSettings":{"Networks":{m.EDGE:{"IPAddress":"172.29.241.4","NetworkID":EDGE}},"Ports":{}},
                "Mounts":[{"Type":"bind","Destination":DEST,"Source":SOURCE,"RW":False,"Mode":"ro","Propagation":"rprivate"}]}
    def verify(self,d=None,inventory=None):
        m.check_container(self.d if d is None else d,ID,IMAGE,EDGE,self.inv if inventory is None else inventory)
    def denied(self,change):
        d=copy.deepcopy(self.d);change(d)
        with self.assertRaises(m.Hold):self.verify(d)
    def test_positive(self):self.verify()
    def test_nonroot_numeric_exact(self):
        for u in ("","root","0:65534","65534:0","65534","nobody","65533:65534"):
            self.denied(lambda d:d["Config"].update(User=u))
    def test_network_exact_id_and_no_extra(self):
        self.denied(lambda d:d["NetworkSettings"]["Networks"][m.EDGE].update(NetworkID="d"*64))
        self.denied(lambda d:d["NetworkSettings"]["Networks"].update(extra={}))
        self.denied(lambda d:d["NetworkSettings"]["Networks"][m.EDGE].update(IPAddress="172.29.241.5"))
    def test_bind_mount_denied(self):
        for src in ("/","/root","/home","/etc","/mnt","/fixture/customer/secrets","/fixture/operator","/fixture/identity-issuer/files/other"):
            self.denied(lambda d:d["Mounts"][0].update(Source=src))
        for values in ({"RW":True},{"Mode":"rw"},{"Type":"volume"},{"Propagation":"rshared"},{"Destination":"/run/secrets/tls-key.pem"}):
            self.denied(lambda d:d["Mounts"][0].update(values))
        self.denied(lambda d:d["Mounts"].append(dict(d["Mounts"][0])))
        self.denied(lambda d:d["Mounts"].clear())
    def test_manifest_scope(self):
        for key,val in (("file","../customer/secrets"),("file","/etc/passwd"),("destination","/etc/tls-key.pem"),("readOnly",False)):
            doc=copy.deepcopy(self.doc);doc["mounts"][0][key]=val
            with self.assertRaises(m.Hold):m.validate_inventory(ROOT,doc,file_check=False)
        for key,val in (("uid",0),("gid",0),("uid","65534"),("schema",True)):
            doc=copy.deepcopy(self.doc);doc[key]=val
            with self.assertRaises(m.Hold):m.validate_inventory(ROOT,doc,file_check=False)
    def test_security_boundaries(self):
        for values in ({"Privileged":True},{"CapAdd":["SYS_ADMIN"]},{"DeviceRequests":[{}]},{"VolumesFrom":["other"]},
            {"GroupAdd":["0"]},{"SecurityOpt":["no-new-privileges","seccomp=unconfined"]},
            {"Tmpfs":{"/run/secrets":"mode=1777"}},{"NetworkMode":"host"},{"PortBindings":{"443/tcp":[{}]}},
            {"PidMode":"host"},{"IpcMode":"host"},{"ReadonlyRootfs":False}):
            self.denied(lambda d:d["HostConfig"].update(values))
    def test_image_and_mount_inventory_must_match(self):
        inv=(*self.inv[:2],"sha256:"+"d"*64,self.inv[3])
        with self.assertRaises(m.Hold):self.verify(inventory=inv)
        self.denied(lambda d:d.update(Image="sha256:"+"e"*64))
if __name__=="__main__":unittest.main()
