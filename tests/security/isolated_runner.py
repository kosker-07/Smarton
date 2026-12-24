"""Run W06 fixtures inside an actually restricted container, emitting only counts."""
import contextlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
GROUPS={"connector":"tests/offline/d05", "skills":"tests/offline/d10",
        "isolation":"tests/offline/d11", "quarantine":"tests/security"}
EXPECTED={"connector":23, "skills":20, "isolation":49, "quarantine":26}

def probes():
    status=Path("/proc/self/status").read_text()
    def field(name):
        return re.search(r"^"+name+r":\s+([^\n]+)$",status,re.M).group(1).strip()
    try:
        with open(ROOT/"w06-write-probe","xb") as f:
            f.write(b"unexpected")
        readonly=False
    except OSError:
        readonly=True
    try:
        with socket.create_connection(("192.0.2.1",9),timeout=1):
            network_denied=False
    except OSError:
        network_denied=True
    with open("/tmp/w06-write-probe","xb") as f:
        f.write(b"private tmp")
    Path("/tmp/w06-write-probe").unlink()
    keys=set(os.environ)
    return {"nonroot":os.getuid()==65534 and os.geteuid()==65534,
            "zero_caps":int(field("CapEff"),16)==0,
            "no_new_privileges":field("NoNewPrivs")=="1",
            "readonly_source":readonly,"private_tmp":True,
            "network_denied":network_denied,
            "no_default_route":len(Path("/proc/net/route").read_text().splitlines())==1,
            "clean_environment":keys <= {"PATH","HOME","LANG","PYTHONNOUSERSITE","PYTHONDONTWRITEBYTECODE"}}

def packages():
    output=subprocess.check_output(["dpkg-query","-W","-f=${Package}\t${Version}\n"],
                                    text=True,timeout=15)
    distro=sorted([line.split("\t") for line in output.splitlines() if line])
    python=sorted([[d.metadata["Name"],d.version] for d in importlib.metadata.distributions()])
    return {"os":distro,"python":python,"python_version":sys.version.split()[0]}

def suite(path):
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
        loaded=unittest.TestLoader().discover(path,pattern=("test_artifact_gate.py"
            if path==GROUPS["quarantine"] else "test_*.py"))
        result=unittest.TextTestRunner(stream=io.StringIO()).run(loaded)
    return {"run":result.testsRun,
            "pass":result.testsRun-len(result.errors)-len(result.failures)-len(result.skipped)
                   -len(result.expectedFailures)-len(result.unexpectedSuccesses),
            "fail":len(result.errors)+len(result.failures)+len(result.unexpectedSuccesses),
            "skip":len(result.skipped)+len(result.expectedFailures)}

def main():
    candidate=sys.argv[1]
    if not re.fullmatch("[a-f0-9]{40}",candidate):
        raise SystemExit(1)
    actual=probes()
    groups={key:suite(path) for key,path in GROUPS.items()}
    receipt={"candidate":candidate,"probes":actual,"groups":groups,"inventory":packages()}
    print(json.dumps(receipt,sort_keys=True,separators=(",",":")))
    if not all(v is True for v in actual.values()) or any(
            groups[k] != {"run":n,"pass":n,"fail":0,"skip":0} for k,n in EXPECTED.items()):
        raise SystemExit(1)

if __name__=="__main__":
    main()
