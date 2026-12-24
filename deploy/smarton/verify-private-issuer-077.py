"""Validate reviewed issuer container configuration without reading issuer data.

The local owner supplies a separately reviewed, immutable mount manifest hash.
Only individually listed dedicated bind **files**, read-only, are admitted.
No owner-local customer/operator credentials, host roots or writable host binds.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

EDGE="smarton-owner-local-075_edge"
HEX=r"[0-9a-f]{64}"
NAME=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}"

class Hold(ValueError): pass

def need(ok):
    if not ok: raise Hold("private issuer configuration rejected")

def unique(pairs):
    result=dict(pairs);need(len(result)==len(pairs));return result

def json_doc(raw):
    return json.loads(raw,object_pairs_hook=unique)

def checked_directory(path):
    st=path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not(st.st_mode&0o022)
         and path.resolve(strict=True)==path)

def load_inventory(root,expected):
    need(re.fullmatch(HEX,expected) is not None and root.is_absolute() and root.resolve(strict=True)==root)
    dedicated=root/"identity-issuer"
    checked_directory(dedicated)
    checked_directory(dedicated/"files")
    fd=os.open(dedicated/"mount-inventory.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not(s.st_mode&0o222) and 0<s.st_size<=16384)
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(16385)
        need(len(raw)==s.st_size and hashlib.sha256(raw).hexdigest()==expected)
    finally:os.close(fd)
    return validate_inventory(root,json_doc(raw))

def validate_inventory(root,doc,file_check=True):
    need(type(doc) is dict and set(doc)=={"schema","uid","gid","image","mounts"} and type(doc["schema"]) is int and doc["schema"]==1)
    uid,gid,image=doc["uid"],doc["gid"],doc["image"]
    need(type(uid) is int and type(gid) is int and 1<=uid<=65534 and 1<=gid<=65534 and type(image) is str and re.fullmatch("sha256:"+HEX,image) is not None)
    mounts=doc["mounts"];need(type(mounts) is list and 0<=len(mounts)<=16)
    approved={}
    for m in mounts:
        need(type(m) is dict and set(m)=={"file","destination","readOnly"} and m["readOnly"] is True)
        name,dest=m["file"],m["destination"]
        need(type(name) is str and re.fullmatch(NAME,name) is not None and name not in (".",".."))
        need(type(dest) is str and re.fullmatch(r"/run/owner-issuer/"+NAME,dest) is not None
             and PurePosixPath(dest).parent==PurePosixPath("/run/owner-issuer"))
        source=root/"identity-issuer"/"files"/name
        need(dest not in approved and str(source) not in approved.values())
        if file_check:
            st=source.lstat()
            # Single files only, no symlink or hardlink, read-only to host
            # non-root, owned by root. Public assets may be 0444; issuer-only
            # credentials must be dedicated root:reviewed-gid 0440.
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
                 and ((st.st_gid==gid and stat.S_IMODE(st.st_mode)==0o440) or
                      (st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o444))
                 and source.resolve(strict=True)==source)
        approved[dest]=str(source)
    return uid,gid,image,approved

def check_container(d,id,image,edge,inventory):
    uid,gid,reviewed_image,approved=inventory
    need(all(type(v) is str and re.fullmatch(HEX,v) for v in (id,edge)) and
         type(image) is str and re.fullmatch("sha256:"+HEX,image) and image==reviewed_image)
    h=d["HostConfig"];c=d["Config"];n=d["NetworkSettings"]
    need(d["Id"]==id and d["Image"]==image and d["State"]["Running"] is True and c["User"]==f"{uid}:{gid}")
    networks=n["Networks"]
    need(set(networks)=={EDGE} and networks[EDGE]["IPAddress"]=="172.29.241.4" and networks[EDGE]["NetworkID"]==edge)
    need(h["NetworkMode"]==EDGE and not h["PortBindings"] and not any((n.get("Ports") or {}).values()) and h["Privileged"] is False)
    need(not h.get("CapAdd") and "ALL" in (h.get("CapDrop") or []) and not h.get("Devices")
         and not h.get("DeviceRequests") and not h.get("DeviceCgroupRules") and not h.get("VolumesFrom")
         and h.get("PidMode") in ("","private",None) and h.get("IpcMode") in ("","private","none",None)
         and h.get("ReadonlyRootfs") is True and not h.get("GroupAdd"))
    # No unconfined profile or extra security switches; explicit NNP required.
    opts=h.get("SecurityOpt") or []
    need(type(opts) is list and set(opts) in ({"no-new-privileges"},{"no-new-privileges:true"}))
    # Optional nonpersistent temp only. A writable host bind is never approved.
    tmp=h.get("Tmpfs") or {}
    need(type(tmp) is dict and set(tmp)<= {"/tmp"} and
         all(type(v) is str and v in ("mode=1777","rw,nosuid,nodev,noexec,mode=1777") for v in tmp.values()))
    got={}
    for m in d["Mounts"]:
        dest=m["Destination"];kind=m["Type"]
        if kind=="tmpfs":
            need(dest=="/tmp" and dest in tmp and not m.get("Source"))
            continue
        need(kind=="bind" and dest in approved and dest not in got and
             m["Source"]==approved[dest] and m["RW"] is False and m.get("Mode")=="ro"
             and m.get("Propagation") in ("rprivate","private"))
        got[dest]=m["Source"]
    need(got==approved)

def main():
    need(len(sys.argv)==6)
    root,expected,id,image,edge=sys.argv[1:]
    inventory=load_inventory(Path(root),expected)
    body=json_doc(sys.stdin.buffer.read(1048577));need(type(body) is list and len(body)==1)
    check_container(body[0],id,image,edge,inventory)
    print("exact reviewed private issuer configuration verified")

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("Private issuer isolation HOLD") from None
