import pathlib
import sys
import unittest

DEPLOY = pathlib.Path(__file__).resolve().parents[2] / "deploy/smarton"
sys.path.insert(0, str(DEPLOY))
from entry import TRUSTED_PROXY, trusted_proxy
from local_network import plan


class LocalNetworkTests(unittest.TestCase):
    def test_proxy_default_is_unchanged_and_only_local_may_override(self):
        for profile in ("production", "local"):
            self.assertEqual(trusted_proxy({}, profile), "172.29.241.2")
        self.assertEqual(TRUSTED_PROXY, "172.29.241.2")
        env = {"SMARTON_TRUSTED_PROXY": "10.213.78.2"}
        self.assertEqual(trusted_proxy(env, "local"), "10.213.78.2")
        self.assertEqual(env, {})
        for profile, value in (("production", "10.213.78.2"), ("production", "172.29.241.2"),
                               ("local", "*"), ("local", ""), ("local", "8.8.8.8"), ("local", "0.0.0.0"),
                               ("local", "127.0.0.1"), ("local", "10.213.78.0/24"),
                               ("local", "10.213.78.2,10.213.78.3")):
            with self.subTest((profile, value)), self.assertRaises(ValueError):
                trusted_proxy({"SMARTON_TRUSTED_PROXY": value}, profile)

    def test_plan_fixes_distinct_addresses_and_rejects_bad_cidrs(self):
        good = {"SMARTON_LOCAL_EDGE_CIDR": "10.213.78.0/24", "SMARTON_LOCAL_DB_CIDR": "10.213.79.0/24"}
        self.assertEqual([str(x) for x in plan(good)[2:]], ["10.213.78.2", "10.213.78.3"])
        for key, value in (("SMARTON_LOCAL_DB_CIDR", "10.213.78.0/25"), ("SMARTON_LOCAL_EDGE_CIDR", "8.8.8.0/24"),
                           ("SMARTON_LOCAL_EDGE_CIDR", "10.0.0.0/8"), ("SMARTON_LOCAL_EDGE_CIDR", "10.213.78.1/24")):
            with self.subTest(value), self.assertRaises(ValueError):
                plan(dict(good, **{key: value}))


if __name__ == "__main__":
    unittest.main()
