import ipaddress
import os
import pathlib
import sys
import tempfile
import unittest

DEPLOY = pathlib.Path(__file__).resolve().parents[2] / "deploy/smarton"
sys.path.insert(0, str(DEPLOY))
from closed_preflight import cidr, hba, inventory, reject_overlap
from roles import CANONICAL, OWNER, RUNTIME


class ClosedProfileTests(unittest.TestCase):
    def test_cidr_is_private_small_and_never_the_trusted_proxy(self):
        self.assertEqual(str(cidr("10.213.77.0/24")), "10.213.77.0/24")
        for raw in ("8.8.8.0/24", "10.0.0.0/8", "10.213.77.1/24", "10.213.77.0/29",
                    "172.29.241.0/24", "0.0.0.0/0", "fd00::/64", ""):
            with self.subTest(raw), self.assertRaises(ValueError):
                cidr(raw)

    def test_overlap_rejected_both_directions(self):
        net = cidr("10.213.77.0/24")
        reject_overlap(net, ["172.29.0.0/16", "10.213.78.0/24"])
        for used in ("10.213.0.0/16", "10.213.77.128/25", "10.213.77.5"):
            with self.subTest(used), self.assertRaises(ValueError):
                reject_overlap(net, [used])

    def test_hba_changes_only_the_pinned_network(self):
        old = (DEPLOY / "pg_hba.conf").read_text().splitlines()
        new = hba(ipaddress.ip_network("10.213.77.0/24")).splitlines()
        changed = [(a, b) for a, b in zip(old, new, strict=True) if a != b]
        self.assertEqual(changed, [("hostssl smarton all 172.29.242.0/24 scram-sha-256",
                                    "hostssl smarton all 10.213.77.0/24 scram-sha-256")])

    def test_inventory_rejects_identity_extra_and_loose_files(self):
        uid = os.getuid()
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            root = pathlib.Path(tmp)
            def put(path, mode=0o400):
                path.write_text("x"); path.chmod(mode)
            for folder, names in (("bootstrap", (OWNER, *CANONICAL)), ("migrate", (OWNER,)),
                                  ("customer", RUNTIME), ("identity", ())):
                (root / folder).mkdir(mode=0o700)
                for name in names: put(root / folder / name)
            for name in ("db-admin-password", "db-server-key", "db-server-cert", "smarton-db-ca.pem"):
                put(root / name)
            inventory(root, uid, uid)
            for path in (root / "identity/smarton-oidc-policy.json", root / "customer" / OWNER):
                put(path)
                with self.assertRaises(ValueError): inventory(root, uid, uid)
                path.unlink()
            (root / "db-admin-password").chmod(0o644)
            with self.assertRaises(ValueError): inventory(root, uid, uid)


if __name__ == "__main__":
    unittest.main()
