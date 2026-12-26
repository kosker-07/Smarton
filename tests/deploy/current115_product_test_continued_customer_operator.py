"""Exact separate continued-only customer scope operator, source HOLD.

Original customer-only independent operator intentionally allows two
non-tmpfs mounts. New continued runtime has one additional fixed protected
root-only local PostgreSQL socket bind. Compile only that precise profile
difference and distinct prep policy purpose; old operator remains immutable.
Signs the SAME customer-only limited packet plus distinct initial synthetic
business entitlement; no owner/START/claim/provider or real customer.
"""
from hashlib import sha1
from pathlib import Path
import argparse,json,os,stat,sys
from internal.runtime.current115_product_test_native_identity import need
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,failure_category
from tests.deploy.current115_product_test_short_socket_path import short_socket_path
from tests.deploy.current115_product_test_business_entitlement import sign_business_entitlement
ROOT=Path(__file__).resolve().parents[2]
ORIGINAL="tests/deploy/current115_product_test_business_operator.py"
ORIGINAL_BLOB="0aa2e4a87f83c2b17266a58270b8413ec3be9b26"
REVIEWED_CONTINUED_CUSTOMER_OPERATOR_PINS=(
    ("tests/deploy/current115_product_test_business_operator.py","0aa2e4a87f83c2b17266a58270b8413ec3be9b26"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("deploy/smarton/customer-current115-product-test-continued-runtime/phase-profile.json","c905c1a743ba1d81c3a57202690266444116471f"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
    ("tests/deploy/current115_product_test_short_socket_path.py","50092e5da23932b5349b5de46e1dad619741e5dc"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
)
OLD_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_PREP_POLICY_V1"
CONTINUED_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_CUSTOMER_ONLY_PREP_POLICY_V1"
CONTINUED_IMAGE_LABEL="smarton.product-test.continued-runtime"
CONTINUED_IMAGE_VALUE="customer-only-initial-v1"
VOLATILE="/run/smarton-product-test-business-volatile"
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_CONTINUED_CUSTOMER_OPERATOR_PINS))
    for name,want in REVIEWED_CONTINUED_CUSTOMER_OPERATOR_PINS:
        path=ROOT/name;need(path.is_file() and not path.is_symlink());raw=path.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def _directory(path,uid,gid,mode):
    a=path.lstat();need(path.is_absolute() and path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(uid,gid,mode));return a
def verify_continued_target_mounts(target,work,image,p):
    """Exact additional protected local socket only; all original target
    predicates remain independently enforced by the compiled old operator.
    """
    need(type(target) is dict and type(image) is dict and type(p) is dict and isinstance(work,Path))
    _directory(work,0,0,0o700);runtime=work/"runtime";socket=short_socket_path(work);parent=socket.parent
    _directory(runtime,0,0,0o700);a=_directory(parent,0,0,0o700);b=_directory(socket,70,70,0o700)
    need(set(os.listdir(parent))=={"s"} and not os.listdir(socket))
    need((target["State"]["Status"],target["State"]["Running"])==("created",False))
    need(image["Id"]==target["Image"]==p["target_image_id"] and image["Config"]["Labels"].get(BUSINESS_LABEL)==p["token"] and image["Config"]["Labels"].get(CONTINUED_IMAGE_LABEL)==CONTINUED_IMAGE_VALUE and image["Config"]["Entrypoint"]==["/usr/local/bin/smarton-product-test-business-runtime"])
    mounts=target["Mounts"];need(type(mounts) is list)
    # Exact original two non-tmpfs mounts PLUS one exact socket bind. No
    # duplicate/extra destination, optional extra tmpfs or arbitrary source.
    actual=[x for x in mounts if x["Type"]!="tmpfs"];tmp=[x for x in mounts if x["Type"]=="tmpfs"]
    need(len(actual)==3 and {x["Destination"]:(x["Type"],x["RW"]) for x in actual}=={"/var/lib/postgresql/data":("volume",True),"/run/smarton-product-test-business-runtime":("bind",False),"/var/run/postgresql":("bind",True)})
    need(len(tmp)<=1 and all(x["Destination"]==VOLATILE for x in tmp))
    need(target["HostConfig"]["Tmpfs"]=={VOLATILE:"uid=0,gid=70,mode=0710"})
    by={x["Destination"]:x for x in actual}
    need(by["/var/lib/postgresql/data"]["Name"]==p["target_volume"] and by["/run/smarton-product-test-business-runtime"]["Source"]==str(runtime) and by["/var/run/postgresql"]["Source"]==str(socket))
    # Keep exact static protected directories stable while inspecting.
    a2=_directory(parent,0,0,0o700);b2=_directory(socket,70,70,0o700)
    need((a.st_dev,a.st_ino,b.st_dev,b.st_ino)==(a2.st_dev,a2.st_ino,b2.st_dev,b2.st_ino) and not os.listdir(socket) and set(os.listdir(parent))=={"s"})
    return True
OLD_TARGET='    need({x["Destination"]:(x["Type"],x["RW"]) for x in target["Mounts"] if x["Type"]!="tmpfs"}=={"/var/lib/postgresql/data":("volume",True),"/run/smarton-product-test-business-runtime":("bind",False)})'
NEW_TARGET='    need(verify_continued_target_mounts(target,work,image,p))'
OLD_FIELDS_END='"request_key","expires_at","signing_public_sha"))'
NEW_FIELDS_END='"request_key","expires_at","signing_public_sha","business_entitlement_until"))'
OLD_RETURN='    return binding.digest'
NEW_RETURN='    entitlement_raw,entitlement_signature=sign_business_entitlement(binding=binding,scratch=scratch,operation_packet=packet,operation_signature=protected_read(work/"customer-only-packet.sig",64),entitlement_until=p["business_entitlement_until"],private_key=key,now=int(time.time()))\n    write(work/"continued-entitlement.json",entitlement_raw);write(work/"continued-entitlement.sig",entitlement_signature)\n    return binding.digest'
def compile_continued_customer_operator():
    raw=(ROOT/ORIGINAL).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==ORIGINAL_BLOB)
    source=raw.decode("utf-8");need(all(source.count(x)==1 for x in (OLD_TARGET,OLD_PURPOSE,OLD_FIELDS_END,OLD_RETURN)))
    return source.replace(OLD_TARGET,NEW_TARGET,1).replace(OLD_PURPOSE,CONTINUED_PURPOSE,1).replace(OLD_FIELDS_END,NEW_FIELDS_END,1).replace(OLD_RETURN,NEW_RETURN,1)
def main():
    gate()
    p=argparse.ArgumentParser();p.add_argument("--policy",type=Path,required=True);p.add_argument("--sha",required=True);p.add_argument("--private-fd",type=int,required=True);p.add_argument("--public-sha",required=True);a=p.parse_args()
    ns={"__name__":"reviewed_continued_customer_operator","__file__":str(ROOT/ORIGINAL),"verify_continued_target_mounts":verify_continued_target_mounts,"sign_business_entitlement":sign_business_entitlement}
    try:
        exec(compile(compile_continued_customer_operator(),"<reviewed-continued-customer-only-operator>","exec"),ns)
        result=ns["operator"](a.policy,a.sha,a.private_fd,a.public_sha);print(result,flush=True)
    except Exception as exc:
        cat,err=failure_category(exc);stage=ns.get("STAGE","entry");need(stage in ns.get("OPERATOR_STAGES",{"entry"}))
        print("PRODUCT_TEST_BUSINESS_OPERATOR_DIAGNOSTIC "+json.dumps({"stage":stage,"category":cat,"errno":err},sort_keys=True),file=sys.stderr,flush=True);raise SystemExit(78)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(78)
