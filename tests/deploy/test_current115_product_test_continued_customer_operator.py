"""Actual stopped continued runtime mount/image regression, no runtime start.
No request, signing, business DB, role, network or provider activation.
"""
import json,os,secrets,subprocess,tempfile,unittest
from pathlib import Path
from tests.deploy import current115_product_test_continued_customer_operator as c
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL
ROOT=Path(__file__).resolve().parents[2]
BASE="smarton-continued-operator-base:review"
def cmd(*args,timeout=30):
    q=subprocess.run(args,capture_output=True,timeout=timeout)
    if q.returncode!=0:raise RuntimeError("fixed stopped fixture command HOLD")
    return q.stdout
class Cases(unittest.TestCase):
    def test_exact_compiled_original_only_mount_predicate_and_distinct_purpose(self):
        old=(ROOT/c.ORIGINAL).read_text();new=c.compile_continued_customer_operator();compile(new,"<continued-operator>","exec")
        self.assertEqual(new.replace(c.NEW_TARGET,c.OLD_TARGET,1).replace(c.CONTINUED_PURPOSE,c.OLD_PURPOSE,1).replace(c.NEW_FIELDS_END,c.OLD_FIELDS_END,1).replace(c.NEW_RETURN,c.OLD_RETURN,1),old)
        self.assertEqual(c.REVIEWED_CONTINUED_CUSTOMER_OPERATOR_PINS,())
        with self.assertRaises(Exception):c.gate()
        self.assertIn("customer_request_only=True,owner_start=False,claim=False,product_receipt=False,provider=False",new)
        self.assertIn("continued-entitlement.json",new);self.assertIn("sign_business_entitlement(",new)
    def test_actual_stopped_exact_image_and_three_mounts_negative_paths(self):
        self.assertEqual(os.geteuid(),0)
        token=secrets.token_hex(6);prefix="smarton-product-business-"+token;image=prefix+"-mount-test:review";vol=prefix+"-mount-data";names=[]
        with tempfile.TemporaryDirectory() as td:
            work=Path(td)/prefix;work.mkdir(mode=0o700);runtime=work/"runtime";runtime.mkdir(mode=0o700);parent=work/"p";parent.mkdir(mode=0o700);sock=parent/"s";sock.mkdir(mode=0o700);os.chown(sock,70,70)
            wrong=work/"wrong-socket";wrong.mkdir(mode=0o700);os.chown(wrong,70,70)
            extra=work/"extra";extra.mkdir(mode=0o700)
            image_created=False;volume_created=False
            try:
                cmd("docker","build","-q","--pull=false","--label",BUSINESS_LABEL+"="+token,"--label",c.CONTINUED_IMAGE_LABEL+"="+c.CONTINUED_IMAGE_VALUE,"--build-arg","SMARTON_PRODUCT_TEST_CUSTOMER_RUNTIME_BASE="+BASE,"-f",str(ROOT/"deploy/smarton/customer-current115-product-test-continued-runtime/Dockerfile"),"-t",image,str(ROOT),timeout=180);image_created=True
                im=json.loads(cmd("docker","image","inspect",image))[0];p=dict(token=token,target_image_id=im["Id"],target_volume=vol)
                cmd("docker","volume","create","--label",BUSINESS_LABEL+"="+token,vol);volume_created=True
                def reserve(suffix,path,extra_mount=False):
                    name=prefix+"-"+suffix;names.append(name)
                    args=["docker","create","--name",name,"--network","none","--label",BUSINESS_LABEL+"="+token,"--tmpfs",c.VOLATILE+":uid=0,gid=70,mode=0710",
                    "--mount","type=volume,source="+vol+",target=/var/lib/postgresql/data","--mount","type=bind,source="+str(runtime)+",target=/run/smarton-product-test-business-runtime,readonly",
                    "--mount","type=bind,source="+str(path)+",target=/var/run/postgresql"]
                    if extra_mount:args+=["--mount","type=bind,source="+str(extra)+",target=/run/unapproved,readonly"]
                    ident=cmd(*args,image).decode().strip();obj=json.loads(cmd("docker","inspect",ident))[0];self.assertEqual(obj["State"]["Status"],"created");self.assertEqual(obj["State"]["Running"],False);return obj
                good=reserve("mount-good",sock);self.assertTrue(c.verify_continued_target_mounts(good,work,im,p))
                old={x["Destination"]:(x["Type"],x["RW"]) for x in good["Mounts"] if x["Type"]!="tmpfs"}
                self.assertNotEqual(old,{"/var/lib/postgresql/data":("volume",True),"/run/smarton-product-test-business-runtime":("bind",False)})
                self.assertEqual(len(old),3)
                bad=reserve("mount-wrong",wrong)
                with self.assertRaises(Exception):c.verify_continued_target_mounts(bad,work,im,p)
                bad=reserve("mount-extra",sock,True)
                with self.assertRaises(Exception):c.verify_continued_target_mounts(bad,work,im,p)
                sock.chmod(0o755)
                with self.assertRaises(Exception):c.verify_continued_target_mounts(good,work,im,p)
                sock.chmod(0o700);os.chown(sock,70,0)
                with self.assertRaises(Exception):c.verify_continued_target_mounts(good,work,im,p)
                os.chown(sock,70,70);(sock/"unexpected").write_text("closed-test")
                with self.assertRaises(Exception):c.verify_continued_target_mounts(good,work,im,p)
                (sock/"unexpected").unlink()
                faulty=json.loads(json.dumps(im));faulty["Config"]["Labels"][c.CONTINUED_IMAGE_LABEL]="wrong"
                with self.assertRaises(Exception):c.verify_continued_target_mounts(good,work,faulty,p)
                self.assertTrue(c.verify_continued_target_mounts(good,work,im,p))
                print("ACTUAL_STOPPED_CONTINUED_OPERATOR_EXACT_THIRD_SOCKET_ONLY_OLD_MAP_FALSE",flush=True)
            finally:
                for name in reversed(names):
                    q=subprocess.run(["docker","container","inspect",name],capture_output=True,timeout=5)
                    if q.returncode==0:
                        v=json.loads(q.stdout)[0];self.assertEqual(v["Config"]["Labels"][BUSINESS_LABEL],token);self.assertEqual(v["State"]["Running"],False);cmd("docker","rm","-v",v["Id"])
                    else:self.assertIn(b"No such",q.stderr)
                if volume_created:
                    v=json.loads(cmd("docker","volume","inspect",vol))[0];self.assertEqual(v["Labels"][BUSINESS_LABEL],token);cmd("docker","volume","rm",vol)
                if image_created:
                    v=json.loads(cmd("docker","image","inspect",image))[0];self.assertEqual(v["Config"]["Labels"][BUSINESS_LABEL],token);cmd("docker","image","rm",image)
                print("ACTUAL_STOPPED_CONTINUED_OPERATOR_OWNED_CLEANUP_TRUE",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
