"""Pure effective Docker metadata comparisons; no actual container or authority."""
import ast,copy,unittest
from pathlib import Path
from tests.deploy import current115_product_test_post_start_a01_native_effective_config as e
from tests.deploy import current115_product_test_post_start_a01_native_observer as observer
ROOT=Path(__file__).resolve().parents[2]
IMAGE_ID="sha256:"+"a"*64
NET_ID="b"*64
PINS=("c"*64,"d"*64)
def fixture(kind):
    if kind=="db":
        entry=["docker-entrypoint.sh"];base_cmd=["postgres"];cmd=list(e.DB_COMMAND);user="";working=""
        env=e.db_environment("smarton_product_test_ci_admin");ref="postgres@sha256:"+"e"*64;net="fresh-db"
        mounts=(("volume","fresh-volume","/var/lib/postgresql/data",True),("bind","/root/identity-db","/run/product-test-idp-db",False),("bind","/root/identity-db/init.sql","/docker-entrypoint-initdb.d/00-product-test.sql",False))
    elif kind=="issuer":
        entry=list(e.ISSUER_ENTRY);base_cmd=None;cmd=None;user="1000:0";working="/opt/keycloak"
        env=e.issuer_environment("1"*64,"2"*64);ref="fresh-issuer:review";net="fresh-db"
        mounts=(("bind","/root/issuer","/run/smarton-product-test-idp",False),("bind","/root/active-realm.json","/opt/keycloak/data/import/smarton-product-review-test-realm.json",False))
    else:
        entry=list(e.REVIEWER_ENTRY);base_cmd=None;cmd=list(PINS);user="65534:65534";working="/app"
        env=e.reviewer_environment();ref="fresh-app:review";net="fresh-ui"
        mounts=(("bind","/root/reviewer","/run/smarton-product-test-post-start-a01-reviewer",False),("bind","/root/state","/run/smarton-product-test-post-start-a01-reviewer-state",True))
    base={"Entrypoint":entry,"Cmd":base_cmd,"User":user,"WorkingDir":working,"Env":["PATH=/usr/bin","LANG=C"]}
    image={"Id":IMAGE_ID,"Config":base}
    cfg={"Entrypoint":entry,"Cmd":cmd,"User":user,"WorkingDir":working,"Image":ref,"Env":base["Env"]+[k+"="+v for k,v in env.items()]}
    host=dict(NetworkMode=net,Privileged=False,PublishAllPorts=False,PortBindings={},AutoRemove=False,RestartPolicy={"Name":"no","MaximumRetryCount":0},
        PidMode="",UTSMode="",UsernsMode="",IpcMode="private",Runtime="runc",ReadonlyRootfs=kind=="reviewer",
        CapDrop=None if kind=="db" else ["ALL"],SecurityOpt=None if kind=="db" else ["no-new-privileges:true"],
        Sysctls=None if kind=="db" else {"net.ipv4.ip_unprivileged_port_start":"0"},Tmpfs={"/tmp":"mode=1777"} if kind=="reviewer" else None,
        Mounts=[dict(Type=k,Source=s,Target=d,ReadOnly=not rw) for k,s,d,rw in mounts])
    actual_mounts=[dict(Type=k,Source=s,Destination=d,RW=rw,Propagation="rprivate",**({"Name":s} if k=="volume" else {})) for k,s,d,rw in mounts]
    item={"Image":IMAGE_ID,"Config":cfg,"HostConfig":host,"Path":entry[0],"Args":entry[1:]+(cmd or []),"Mounts":actual_mounts,
          "NetworkSettings":{"Ports":{},"Networks":{net:{"IPAMConfig":{"IPv4Address":"10.220.44.12"},"NetworkID":NET_ID,"IPAddress":"","EndpointID":""}}},
          "State":{"Running":False,"Status":"created"}}
    params=dict(kind=kind,image_id=IMAGE_ID,image_ref=ref,network=net,environment=env,mounts=mounts,reviewer_pins=PINS if kind=="reviewer" else ())
    return item,image,params
class Cases(unittest.TestCase):
    def test_exact_reviewed_recipes_and_effective_config_metadata(self):
        for kind in ("db","issuer","reviewer"):
            with self.subTest(kind=kind):
                item,image,params=fixture(kind);self.assertIsNone(e.validate_effective_config(item,image,**params))
                for path,val in ((("Path",),"other"),(("Args",),["other"]),(("Config","Entrypoint"),["other"]),
                    (("Config","Cmd"),["other"]),(("Config","WorkingDir"),"/other"),(("Config","User"),"other"),
                    (("Config","Image"),"other"),(("Config","Env"),item["Config"]["Env"]+["HOST_UNREVIEWED=1"]),
                    (("Config","Env"),item["Config"]["Env"]+["PATH=/other"]), (("HostConfig","NetworkMode"),"host"),
                    (("HostConfig","Privileged"),True),(("HostConfig","CapAdd"),["SYS_ADMIN"]),(("HostConfig","PidMode"),"host"),
                    (("HostConfig","IpcMode"),"host"),(("HostConfig","ReadonlyRootfs"),kind!="reviewer"),(("HostConfig","Devices"),[{}]),
                    (("HostConfig","SecurityOpt"),["unconfined"]),(("HostConfig","Sysctls"),{"other":"1"}),
                    (("HostConfig","Tmpfs"),{"/data":"rw"}),(("HostConfig","Mounts"),[]),(("Mounts",),[])):
                    bad=copy.deepcopy(item);target=bad
                    for part in path[:-1]:target=target[part]
                    target[path[-1]]=val
                    with self.subTest(field=path):
                        with self.assertRaises(Exception):e.validate_effective_config(bad,image,**params)
                badimage=copy.deepcopy(image);badimage["Id"]="sha256:"+"1"*64
                with self.assertRaises(Exception):e.validate_effective_config(item,badimage,**params)
                bad=copy.deepcopy(item);badimage=copy.deepcopy(image);badimage["Config"]["Env"].append("POSTGRES_PASSWORD=synthetic-unexpected")
                bad["Config"]["Env"].append("POSTGRES_PASSWORD=synthetic-unexpected")
                with self.assertRaises(Exception):e.validate_effective_config(bad,badimage,**params)
    def test_projected_stopped_endpoint_distinct_from_actual_live(self):
        item,_,params=fixture("reviewer");net=params["network"];ip="10.220.44.12"
        args=dict(name=net,network_id=NET_ID,ip=ip,running=False)
        self.assertIsNone(e.validate_endpoint(item,**args))
        blank=copy.deepcopy(item);blank["NetworkSettings"]["Networks"][net]["NetworkID"]=""
        self.assertIsNone(e.validate_endpoint(blank,**args))
        for fld,val in (("NetworkID","f"*64),("IPAddress",ip),("EndpointID","e"*64),("IPAMConfig",{"IPv4Address":"10.220.44.11"})):
            bad=copy.deepcopy(item);bad["NetworkSettings"]["Networks"][net][fld]=val
            with self.assertRaises(Exception):e.validate_endpoint(bad,**args)
        live=copy.deepcopy(item);live["State"]={"Running":True,"Status":"running"};live["NetworkSettings"]["Networks"][net].update(IPAddress=ip,EndpointID="e"*64)
        self.assertIsNone(e.validate_endpoint(live,**(args|{"running":True})))
        for fld,val in (("NetworkID",""),("IPAddress",""),("EndpointID","")):
            bad=copy.deepcopy(live);bad["NetworkSettings"]["Networks"][net][fld]=val
            with self.assertRaises(Exception):e.validate_endpoint(bad,**(args|{"running":True}))
    def test_reviewed_creation_command_source_and_closed_observer(self):
        text=(ROOT/"tests/deploy/current115_product_test_post_start_a01_native_host.py").read_text()
        tree=ast.parse(text);fresh=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="_fresh_native")
        db=next(x for x in ast.walk(fresh) if isinstance(x,ast.Call) and isinstance(x.func,ast.Attribute) and x.func.attr=="start" and x.args and isinstance(x.args[0],ast.Name) and x.args[0].id=="db")
        parts=db.args[1].elts;start=next(i for i,x in enumerate(parts) if isinstance(x,ast.Constant) and x.value=="-c")
        self.assertEqual(tuple(x.value for x in parts[start:]),e.DB_COMMAND)
        self.assertEqual(e.issuer_environment("a"*64,"b"*64)["SMARTON_PRODUCT_TEST_PROJECTION_SHA256"],"b"*64)
        self.assertEqual(e.reviewer_environment()["SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE"],"1")
        self.assertFalse(observer.REVIEWED_PHASE2_NATIVE_OBSERVER_PINS)
        with self.assertRaises(Exception):observer.gate()
if __name__=="__main__":unittest.main(verbosity=2)
