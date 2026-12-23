"""Closed local profile checks. Run as root. Never prints secret values.

prepare: write the pg_hba file for the chosen CIDR into the new secret directory.
check:   exact secret inventory, ownership, empty identity folder, unused CIDR.
"""
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from roles import CANONICAL, OWNER, RUNTIME

PROJECT_NETWORK = "smarton-closed-patched_database"
PINNED_LINE = "hostssl smarton all 172.29.242.0/24 scram-sha-256"
# Fixed --forwarded-allow-ips value in entry.py. No peer may ever hold it here.
TRUSTED_PROXY = ipaddress.ip_address("172.29.241.2")
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
UID = 65534


def cidr(raw):
    net = ipaddress.ip_network(raw, strict=True)
    if net.version != 4 or not 24 <= net.prefixlen <= 28 or not any(net.subnet_of(p) for p in PRIVATE):
        raise ValueError("private IPv4 /24 to /28 required")
    if TRUSTED_PROXY in net:
        raise ValueError("CIDR contains the trusted proxy address")
    return net


def reject_overlap(net, used):
    for other in used:
        if net.overlaps(ipaddress.ip_network(other, strict=False)):
            raise ValueError("CIDR overlaps an existing network")


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def networks_in_use():
    """Docker and host routes, except this project's own existing network."""
    used, own = [], []
    ids = docker("network", "ls", "-q").split()
    for item in json.loads(docker("network", "inspect", *ids)) if ids else []:
        subnets = [c["Subnet"] for c in (item.get("IPAM", {}).get("Config") or [])
                   if ":" not in c.get("Subnet", ":")]
        (own if item["Name"] == PROJECT_NETWORK else used).extend(subnets)
    out = subprocess.run(["ip", "-j", "-4", "route"], check=True, capture_output=True, text=True).stdout
    routes = [r["dst"] for r in json.loads(out) if r["dst"] != "default"]
    return used + [r for r in routes if r not in own], own


def hba(net):
    text = (Path(__file__).resolve().parent / "pg_hba.conf").read_text()
    if text.count(PINNED_LINE) != 1:
        raise ValueError("unexpected pg_hba source")
    return text.replace(PINNED_LINE, PINNED_LINE.replace("172.29.242.0/24", str(net)))


def owned(path, uid, modes):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) not in modes or not st.st_size:
        raise ValueError("secret file ownership or mode")


def inventory(root, uid=UID, admin=0):
    if not root.is_absolute() or root.is_symlink() or root.resolve(strict=True) != root:
        raise ValueError("absolute unsymlinked secret directory required")
    checkout = Path(__file__).resolve().parents[2]
    if root == checkout or checkout in root.parents:
        raise ValueError("secret directory within checkout")
    st = root.stat()
    if st.st_uid != admin or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("secret directory must be private")
    for name, allowed in (("bootstrap", (OWNER, *CANONICAL)), ("migrate", (OWNER,)),
                          ("customer", RUNTIME), ("identity", ())):
        folder = root / name
        st = folder.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError("secret folder ownership or mode")
        if {x.name for x in folder.iterdir()} != set(allowed):
            raise ValueError("unexpected credentials; identity must stay empty")
        for item in allowed:
            owned(folder / item, uid, {0o400})
    owned(root / "db-admin-password", uid, {0o400})
    owned(root / "db-server-key", admin, {0o600, 0o400})
    for name in ("db-server-cert", "smarton-db-ca.pem"):
        if not (root / name).is_file() or (root / name).is_symlink():
            raise ValueError("database certificate missing")


def main(mode):
    root = Path(os.environ["SMARTON_SECRET_DIR"])
    net = cidr(os.environ["SMARTON_CLOSED_DB_CIDR"])
    if os.environ.get("SMARTON_OIDC_ENABLE") != "0":
        raise ValueError("closed profile requires OIDC disabled")
    if any(os.environ.get(k,'0')!='0' for k in ('SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED')):raise ValueError('closed GA4 customer mode disabled')
    inventory(root)
    used, own = networks_in_use()
    if own and own != [str(net)]:
        raise ValueError("existing closed network uses another CIDR")
    reject_overlap(net, used)
    target = root / "closed-pg_hba.conf"
    if mode == "prepare":
        with target.open("x") as f:
            f.write(hba(net))
        os.chmod(target, 0o444)
    elif mode != "check":
        raise ValueError("prepare or check")
    if target.is_symlink() or target.lstat().st_uid != 0 or target.read_text() != hba(net):
        raise ValueError("pg_hba does not match the chosen CIDR")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or os.geteuid() != 0:
            raise ValueError("one mode and root required")
        main(sys.argv[1])
        print("Closed local prerequisites verified; login stays disabled")
    except Exception as error:
        # Own messages contain no values; other exception text is withheld.
        detail = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Closed local check failed: " + detail) from None
