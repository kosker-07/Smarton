#!/usr/bin/env python3
"""Current115 intended Hostinger operator skeleton: source validation ONLY.

Never connects to a host, invokes Docker, reads protected paths, provisions
credentials, configures DNS, creates resources, or starts a service. Matching
source/manifest proves only this closed handoff. A separate independently
reviewed production operator and final release candidate remain mandatory.
"""
from hashlib import sha1
from pathlib import Path
import argparse,json,re,sys

ROOT=Path(__file__).resolve().parents[2]
MANIFEST="deploy/smarton/customer-current115-hostinger-hold.review.json"
MANIFEST_BLOB="35b371675ddc1f928e59947f59dc8617bbdc969c"
TEMPLATE="deploy/smarton/compose.customer-current115-hostinger-hold.yaml"
TEMPLATE_BLOB="67ee602663703239d31e46dcb1154948c991bb6a"
HOLD=78
HOLD_COMMAND="printf '%s\\n' 'SMARTon current115 Hostinger production profile HOLD' >&2; exit 78"
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
PROFILE="current115-hostinger-hold"
class Rejected(RuntimeError):pass
def need(ok):
    if ok is not True:raise Rejected("current115 source/closed topology unavailable")
def blob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def exact(root,relative,want):
    path=Path(relative)
    need(not path.is_absolute() and ".." not in path.parts and re.fullmatch(r"[a-f0-9]{40}",want) is not None)
    full=root/path
    need(full.is_file() and not full.is_symlink() and full.resolve().is_relative_to(root.resolve()))
    raw=full.read_bytes();need(blob(raw)==want)
    return raw
def pairs(items):
    out={}
    for k,v in items:
        need(k not in out);out[k]=v
    return out
def parse(raw):return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs)
def required(var):return "${"+var+":?independent immutable release evidence required}"
def validate(root=ROOT):
    """Validate immutable repository sources only; protected paths remain strings."""
    root=Path(root).resolve()
    m=parse(exact(root,MANIFEST,MANIFEST_BLOB))
    t=parse(exact(root,TEMPLATE,TEMPLATE_BLOB))
    need(m["schema"]=="smarton-current115-hostinger-production-operator-hold-v1" and m["state"]=="HOLD" and m["activationAuthorized"] is m["productionReady"] is m["deployable"] is False)
    need(m["template"]==TEMPLATE and m["templateGitBlob"]==TEMPLATE_BLOB)
    need(len(m["sourcePins"])==23)
    for p,digest in m["sourcePins"].items():exact(root,p,digest)
    package=m["packageEvidence"];installer=m["historicalInstaller"];top=m["topology"];inputs=m["operatorInputs"]
    need(package["checks"]==59 and package["run"]==51880727429 and package["immutableReleaseImageReferences"] is None and len(package["imageWitnesses"])==7)
    need(installer["commit"]=="09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e" and installer["tree"]=="e5c37349c0cb251977e2feaf560e21ae508090b8" and installer["phases"]==115 and installer["journalRecords"]==230 and installer["network"]=="none" and installer["activation"] is False)
    need(installer["actualTargetCluster"] is installer["actualJournalCommitment"] is installer["approvedAdditiveCatalogPlan"] is None)
    need(all(v is None for v in inputs.values()) and len(inputs)==13)
    need(len(m["closedGates"])==12 and all(v.startswith("HOLD-") for v in m["closedGates"].values()))
    need(m["protectedRoot"]["actualPath"] is None and m["protectedRoot"]["readerEnvNotLoadedByTemplate"] is True and m["healthAndReadiness"]["actualPrivateReadinessVerified"] is False and m["healthAndReadiness"]["publicActivation"] is False)
    need(m["rollback"]["actualHostManifest"] is None and m["rollback"]["automaticRollback"] is False)
    need(top["ownerVolumeOrServiceReuse"] is False and top["allDataMountsReadonlyWhileHold"] is True and top["noPublicPorts"] is True)
    need(all(x["artifactSha256"] is None for x in top["nativeRealms"].values()))
    need(t["name"]=="smarton-current115-hostinger-hold" and set(t)=={"name","x-release-state","services","volumes","networks"})
    slots=t["services"];need(len(slots)==8 and set(slots)==set(top["slots"]))
    need(len(t["volumes"])==3 and set(t["volumes"])==set(top["volumeVariables"]))
    need(len(t["networks"])==7 and set(t["networks"])==set(top["networkVariables"])==set(top["requiredInternalNetworks"]))
    need(len(set(top["volumeVariables"].values()))==3 and len(set(top["networkVariables"].values()))==7)
    for key,v in t["volumes"].items():need(v=={"external":True,"name":required(top["volumeVariables"][key])})
    for key,v in t["networks"].items():need(v=={"external":True,"name":required(top["networkVariables"][key])})
    mounts=[];data=[]
    for name,service in slots.items():
        need(service["profiles"]==[PROFILE] and service["entrypoint"]==["/bin/sh","-ec",HOLD_COMMAND] and service["command"]==[])
        need(service["restart"]=="no" and service["read_only"] is True and service["cap_drop"]==["ALL"] and service["security_opt"]==["no-new-privileges:true"])
        need(not any(k in service for k in ("ports","expose","env_file","build","network_mode","privileged","devices","secrets","configs","volumes_from","pid","ipc")))
        need(service["labels"]=={"smarton.release.state":"HOLD","smarton.release.slot":name})
        want=required(top["images"][name]) if name in top["images"] else PG
        need(service["image"]==want and service["networks"]==top["privateAliases"][name])
        need(all(v=="0" or k=="PGDATA" and v=="/var/lib/postgresql/data/pgdata" for k,v in service.get("environment",{}).items()))
        for v in service.get("volumes",[]):
            need(v["read_only"] is True)
            if v["type"]=="volume":
                need(v["source"] in t["volumes"] and v["target"]=="/var/lib/postgresql/data" and v["volume"]=={"nocopy":True})
                data.append(v["source"])
            elif v["type"]=="bind":
                need(v["source"].startswith("${SMARTON_HOSTINGER_CURRENT115_ROOT:?protected operator root required}/") and not any(x in v["source"] for x in ("/fixture","..","docker.sock")))
                need(v["bind"]=={"create_host_path":False} and "docker.sock" not in v["target"])
                mounts.append(v["source"].split("}/",1)[1])
            else:raise Rejected("unsupported mount")
    need(len(data)==3 and set(data)==set(t["volumes"]))
    need(len(mounts)==10 and set(mounts)==set(m["protectedRoot"]["expectedPathReferences"])-{"reader/reader.env"})
    need(slots["stack-reader"]["x-protected-reader-env-reference"].endswith("/reader/reader.env"))
    need(slots["stack-customer-identity-db"]["healthcheck"]==slots["stack-consent-identity-db"]["healthcheck"]=={"test":["CMD-SHELL","exit 1"]})
    need(set(slots["stack-identity-edge"]["depends_on"])=={"stack-customer-issuer","stack-consent-issuer"} and set(slots["stack-customer-https"]["depends_on"])=={"stack-reader"})
    need(all(set(slots["stack-"+k+"-issuer"]["depends_on"])=={"stack-"+k+"-identity-db"} for k in ("customer","consent")))
    return {"sourceVerified":True,"state":"HOLD","productionReady":False,"activationAuthorized":False,"deployable":False,"slots":8,"externalCustomerStores":3,"requiredPrivateNetworks":7,"futureProtectedBindReferences":len(mounts),"unverifiedGates":sorted(m["closedGates"]),"packageEvidenceRun":package["run"],"noHostAccess":True,"noCredentialRead":True}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("status","check-source","activate"),default="status",nargs="?")
    a=p.parse_args(argv)
    try:report=validate()
    except Exception:
        print("SMARTon current115 Hostinger source validation HOLD",file=sys.stderr)
        return HOLD
    print(json.dumps(report,sort_keys=True))
    # check-source success means matching immutable closed sources, NEVER readiness.
    if a.mode=="check-source":return 0
    return HOLD
if __name__=="__main__":raise SystemExit(main())
