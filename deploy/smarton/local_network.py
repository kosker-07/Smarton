"""Owner-PC network checks for local-https.sh. Never prints secret values.

addresses: print the two fixed edge addresses derived from the chosen CIDR.
prepare:   write the pg_hba file for the chosen database CIDR (root).
check:     both CIDRs unused by other networks, pg_hba matches (root).
"""
import ipaddress
import os
from pathlib import Path
import sys

import closed_preflight as closed

PROJECT = "smarton-local"


def plan(environ):
    edge = private(environ["SMARTON_LOCAL_EDGE_CIDR"])
    database = private(environ["SMARTON_LOCAL_DB_CIDR"])
    if edge.overlaps(database):
        raise ValueError("edge and database CIDR overlap")
    return edge, database, edge[2], edge[3]


def private(raw):
    net = ipaddress.ip_network(raw, strict=True)
    if net.version != 4 or not 24 <= net.prefixlen <= 28 or not any(net.subnet_of(p) for p in closed.PRIVATE):
        raise ValueError("private IPv4 /24 to /28 required")
    return net


def unused(net, name):
    closed.PROJECT_NETWORK = PROJECT + "_" + name
    used, own = closed.networks_in_use()
    if own and own != [str(net)]:
        raise ValueError("existing local network uses another CIDR")
    return used


def main(mode):
    edge, database, proxy, customer = plan(os.environ)
    if mode == "addresses":
        return print(proxy, customer)
    if mode not in ("prepare", "check") or os.geteuid() != 0:
        raise ValueError("addresses, or prepare/check as root")
    # Each list still contains the project's other network; drop exactly that one.
    for net, name, other in ((edge, "edge", database), (database, "database", edge)):
        closed.reject_overlap(net, [u for u in unused(net, name) if u != str(other)])
    target = Path(os.environ["SMARTON_SECRET_DIR"]) / "local-pg_hba.conf"
    if mode == "prepare":
        with target.open("x") as f:
            f.write(closed.hba(database))
        os.chmod(target, 0o444)
    if target.is_symlink() or target.lstat().st_uid != 0 or target.read_text() != closed.hba(database):
        raise ValueError("pg_hba does not match the chosen CIDR")
    print("Local network prerequisites verified")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("one mode required")
        main(sys.argv[1])
    except Exception as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Local network check failed: " + detail) from None
