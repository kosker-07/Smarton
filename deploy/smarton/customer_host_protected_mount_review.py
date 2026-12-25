"""Offline host protected mount metadata preflight, review-only, no secret reads.

Validates the four existing base customer mounts and the distinct signed
broker/reviewer scratch inventories. No Docker, network, launch, or approval.
Does not certify file contents, customer consent, host capacity or live release.
"""
import argparse,hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
MANIFEST=ROOT/"deploy/smarton/customer-strategy-ga4-host.review.json"
PIN="ad3d74413fcd1e6a607374b4cb76c829cabd60be"
HOLD=78
class Reject(Exception):pass
def need(ok,code):
    if not ok:raise Reject(code)
def git_blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def inventory():
    raw=MANIFEST.read_bytes();need(git_blob(raw)==PIN,"inventory-source-pin")
    doc=json.loads(raw)
    need(doc["reviewOnly"] is True and doc["activationAuthorized"] is False and doc["deployable"] is False,"review-only")
    out={}
    for name in ("customer-reader","openai-key-enrollment","customer-identity-issuer","identity-edge"):
        m=doc["services"][name]["protectedMounts"][0]
        need(m["readOnly"] and not m["hardlinks"] and not m["symlinks"] and not m["createHostPath"],"mount-contract")
        uid,gid,mode=m["directoryOwnerMode"].split(":");fu,fg,fm=m["fileOwnerMode"].split(":")
        need(uid==fu=="0" and gid==fg,"mount-owner-contract")
        out[m["hostSlot"]]=(int(gid),int(mode,8),{f:(0,int(gid),int(fm,8)) for f in m["files"]})
    # Signed mTLS adapters have an actual protected scratch route only, not a
    # production broker mount; enrollment key is on protected FD7, never here.
    from internal.runtime.provider_openai_broker_signed_mtls_review import INVENTORY,CA
    from internal.runtime.provider_openai_a01_signed_mtls_receipt_reviewer import CA as R_CA,DSN as R_DSN,CERT as R_CERT,KEY as R_KEY
    out["signed-broker-review-only"]=(42042,0o750,{f:((0,0,0o444) if f==CA else (0,42042,0o440)) for f in INVENTORY})
    out["signed-receipt-review-only"]=(61241,0o750,{f:((0,0,0o444) if f==R_CA else (0,61241,0o440)) for f in (R_CA,R_DSN,R_CERT,R_KEY)})
    return out
def verify(root):
    need(root.is_absolute() and root!=Path("/"),"absolute-dedicated-root")
    # No symlink components. Integrity of parent directories outside this
    # root remains a separate host operator gate.
    for p in (root,*root.parents):
        try:s=p.lstat()
        except OSError:raise Reject("root-unavailable") from None
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"root-path-type")
    try:fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except OSError:raise Reject("root-open") from None
    slots=inventory()
    try:
        rs=os.fstat(fd);need(rs.st_uid==0 and stat.S_IMODE(rs.st_mode)==0o700,"root-owner-mode")
        need(set(os.listdir(fd))==set(slots),"exact-slot-inventory")
        for name,(gid,mode,files) in slots.items():
            try:sf=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            except OSError:raise Reject("slot-open") from None
            try:
                ss=os.fstat(sf);need((ss.st_uid,ss.st_gid,stat.S_IMODE(ss.st_mode))==(0,gid,mode),"slot-owner-mode")
                need(set(os.listdir(sf))==set(files),"exact-file-inventory")
                for f,want in files.items():
                    fs=os.stat(f,dir_fd=sf,follow_symlinks=False)
                    need(stat.S_ISREG(fs.st_mode) and fs.st_nlink==1 and fs.st_size>0,"file-type-link-size")
                    need((fs.st_uid,fs.st_gid,stat.S_IMODE(fs.st_mode))==want,"file-owner-mode")
                now=os.fstat(sf)
                need((ss.st_dev,ss.st_ino,ss.st_mode,ss.st_mtime_ns,ss.st_ctime_ns)==(now.st_dev,now.st_ino,now.st_mode,now.st_mtime_ns,now.st_ctime_ns),"slot-changed")
            finally:os.close(sf)
        now=os.fstat(fd);need((rs.st_dev,rs.st_ino,rs.st_mode,rs.st_mtime_ns,rs.st_ctime_ns)==(now.st_dev,now.st_ino,now.st_mode,now.st_mtime_ns,now.st_ctime_ns),"root-changed")
        return {"metadata_reviewed_slots":len(slots),"metadata_reviewed_files":sum(len(v[2]) for v in slots.values()),"production_ready":False,"activation_authorized":False,"secret_values_read":False}
    finally:os.close(fd)
def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--root",type=Path,required=True);parser.add_argument("--activation",action="store_true")
    args=parser.parse_args(argv)
    if args.activation:
        print("SMARTon host mount review HOLD");return HOLD
    try:print(json.dumps(verify(args.root),sort_keys=True));return 0
    except (Reject,OSError,ValueError,KeyError,TypeError) as exc:
        print("SMARTon host mount review rejected: "+(str(exc) if type(exc) is Reject else "unavailable"));return 1
if __name__=="__main__":sys.exit(main())
