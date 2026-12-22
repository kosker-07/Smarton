"""Trusted-host receipt validator; no upload or claim of complete SBOM review."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from internal.isolation.artifact_gate import approve_artifacts

EXPECTED={"connector":23,"skills":20,"isolation":49,"quarantine":26}
PROBES={"nonroot","zero_caps","no_new_privileges","readonly_source","private_tmp",
        "network_denied","no_default_route","clean_environment"}
IMAGE="sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd"
PKG=re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,160}")
VERSION=re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,160}")
def unique(pairs):
    obj=dict(pairs)
    if len(obj)!=len(pairs):
        raise ValueError("duplicate")
    return obj
def validate(raw,candidate):
    if not re.fullmatch("[a-f0-9]{40}",candidate) or len(raw)>200000:
        raise ValueError("input")
    data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
    if type(data) is not dict or data.keys()!={"candidate","probes","groups","inventory"} or data["candidate"]!=candidate:
        raise ValueError("candidate")
    probes=data["probes"]; groups=data["groups"]; inv=data["inventory"]
    if type(probes) is not dict or probes.keys()!=PROBES or any(v is not True for v in probes.values()):
        raise ValueError("isolation")
    if type(groups) is not dict or groups.keys()!=EXPECTED.keys():
        raise ValueError("groups")
    for key,n in EXPECTED.items():
        row=groups[key]
        if type(row) is not dict or row.keys()!={"run","pass","fail","skip"} or any(type(v) is not int for v in row.values()) or row!={"run":n,"pass":n,"fail":0,"skip":0}:
            raise ValueError("counts")
    if type(inv) is not dict or inv.keys()!={"os","python","python_version"} or not isinstance(inv["python_version"],str) or not VERSION.fullmatch(inv["python_version"]):
        raise ValueError("inventory")
    for category in ("os","python"):
        packages=inv[category]
        if type(packages) is not list or not packages or len(packages)>2000:
            raise ValueError("inventory")
        names=set()
        for row in packages:
            if type(row) is not list or len(row)!=2 or not all(type(x) is str for x in row) or not PKG.fullmatch(row[0]) or not VERSION.fullmatch(row[1]) or row[0] in names:
                raise ValueError("package")
            names.add(row[0])
    return data

def main():
    directory,candidate=Path(sys.argv[1]),sys.argv[2]
    with (directory/"receipt.json").open("rb") as stream:
        raw=stream.read(200001)
    data=validate(raw,candidate)
    # Host validates exact schema/counts before approving these exact bytes.
    # A host-computed pin is not pre-reviewed external dependency clearance.
    approved=approve_artifacts(directory,expected_sha256={"receipt.json":sha256(raw).hexdigest()})
    if len(approved)!=1 or approved[0].content!=raw:
        raise ValueError("receipt")
    # Publish only the immutable bytes returned by the gate, not source paths.
    if len(sys.argv)==4:
        target=Path(sys.argv[3])
        with target.open("xb") as out:
            out.write(approved[0].content)
        target.chmod(0o400)
    print(json.dumps({"candidate":candidate,"image":IMAGE,
         "passed":sum(v["pass"] for v in data["groups"].values()), "groups":data["groups"],
         "probes":data["probes"],"os_packages":len(data["inventory"]["os"]),
         "python_packages":len(data["inventory"]["python"]),
         "inventory_sha256":sha256(json.dumps(data["inventory"],sort_keys=True,separators=(",",":")).encode()).hexdigest(),
         "receipt_sha256":approved[0].digest},sort_keys=True))
if __name__=="__main__":
    main()
