import importlib.util
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy/smarton"
sys.path.insert(0, str(DEPLOY))
from entry import conn, secret, role_secrets, ADMIN, DB, HOST
from roles import CANONICAL, OWNER, RUNTIME
from preflight import validate, IDENTITY

class ConfigTests(unittest.TestCase):
    def test_role_manifest_matches_canonical(self):
        import re
        from internal.db.migration_authority import _runtime_roles, _PLAN
        class Capture:
            def execute(self, query, args):
                self.names = args[0]
                return self
            def fetchall(self):
                return [(n,True,False,False,False,False,False,False,True) for n in self.names]
        c = Capture()
        self.assertTrue(_PLAN[-1][0].startswith("018_"))
        _runtime_roles(c, _PLAN[-1][0])
        self.assertEqual(tuple(c.names), CANONICAL)
        self.assertNotIn(OWNER, RUNTIME)
        self.assertNotIn(ADMIN, RUNTIME)
        self.assertNotIn("role_attempt_fixture_seed", RUNTIME)
        self.assertEqual(len(CANONICAL),len(set(CANONICAL)))

    def test_connections_require_tls_and_exact_role(self):
        d = conn("snapshot_reader","x"*32)
        self.assertEqual((d["host"],d["dbname"],d["user"],d["sslmode"]),(HOST,DB,"snapshot_reader","verify-full"))
        self.assertEqual(d["sslrootcert"],"/run/secrets/smarton-db-ca.pem")

    def test_no_short_or_multiline_secret(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            p=pathlib.Path(tmp)/"p"
            for raw in ("", "weak", "x"*32+"\ny", "x "*20, "x"*31):
                p.write_text(raw)
                with self.assertRaises(ValueError): secret(p)
            p.write_text("x"*32+"\n")
            self.assertEqual(secret(p),"x"*32)

    def test_no_reuse_and_no_missing_roles(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            p=pathlib.Path(tmp)
            (p/"a").write_text("x"*32)
            with self.assertRaises(FileNotFoundError): role_secrets(("a","b"),p)
            (p/"b").write_text("x"*32)
            with self.assertRaises(ValueError): role_secrets(("a","b"),p)
            (p/"b").write_text("y"*32)
            self.assertEqual(set(role_secrets(("a","b"),p)),{"a","b"})

    def test_preflight_exact_separate_role_dirs(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            p=pathlib.Path(tmp)
            for name in ("db-admin-password","db-server-key","db-server-cert","smarton-db-ca.pem","web-cert","web-key"):
                (p/name).touch()
            for folder,names in (("bootstrap",(OWNER,*CANONICAL)),("migrate",(OWNER,)),("customer",RUNTIME),("identity",IDENTITY)):
                (p/folder).mkdir()
                for name in names:(p/folder/name).touch()
            env={"SMARTON_SECRET_DIR":str(p),"SMARTON_PROXY_IMAGE":"nginx@sha256:"+"a"*64,"SMARTON_OIDC_ENABLE":"0"}
            self.assertTrue(validate(env))
            (p/"customer"/OWNER).touch()
            with self.assertRaises(ValueError):validate(env)
            (p/"customer"/OWNER).unlink()
            with self.assertRaises(ValueError):validate(dict(env,SMARTON_PROXY_IMAGE="nginx:latest"))

    def test_local_only_and_no_callback_diagnostics(self):
        local=(DEPLOY/"compose.local.yaml").read_text()
        install=(DEPLOY/"local-install.sh").read_text()
        self.assertIn("ports: !override",local)
        self.assertIn('"127.0.0.1:443:8443"',local)
        self.assertIn("SMARTON_RUNTIME_PROFILE: local",local)
        self.assertIn("SMARTON_PROVIDER_MODE: local_chatgpt",local)
        self.assertIn('SMARTON_DELIVERY_AUTHORIZED: "0"',local)
        self.assertNotIn("vault-master",local)
        self.assertIn("SMARTON_BIND_ADDRESS=127.0.0.1",install)
        self.assertIn("-p smarton-local",install)
        for name in ("nginx.conf","nginx.local.conf"):
            text=(DEPLOY/name).read_text()
            self.assertIn("access_log off;",text)
            self.assertIn("error_log /dev/null emerg;",text)
        self.assertIn("smarton.localhost",(DEPLOY/"nginx.local.conf").read_text())
        self.assertNotIn("smarton.4you-tech.com",(DEPLOY/"nginx.local.conf").read_text())

    def test_runtime_images_are_exactly_pinned(self):
        import re, yaml
        root=DEPLOY.parents[1]
        for path in (root/"Dockerfile.customer",root/"Dockerfile.worker",DEPLOY/"Dockerfile.migrate",DEPLOY/"Dockerfile.postgres",DEPLOY/"Dockerfile.proxy"):
            text=path.read_text()
            self.assertNotIn("apt-get",text)
            self.assertNotIn("apk upgrade",text)
            for source in re.findall(r"^FROM (.+)$",text,re.M):
                self.assertRegex(source,r"^(\$\{SMARTON_PROXY_IMAGE\}|[a-z]+@sha256:[0-9a-f]{64})$")
            for package in re.search(r"apk add --no-cache (.+)",text).group(1).split():
                self.assertRegex(package,r"^[a-z0-9_-]+=[0-9][0-9.]*-r[0-9]+$")
        for name in ("requirements.customer.txt","requirements.migrate.txt","requirements.worker.txt"):
            for line in (DEPLOY/name).read_text().splitlines():
                if not line.startswith("#"):self.assertRegex(line,r"^[a-z-]+==[0-9.]+ --hash=sha256:[0-9a-f]{64}$")
        self.assertIn("pyjwt==2.15.1 ",(DEPLOY/"requirements.customer.txt").read_text())
        c=yaml.safe_load((DEPLOY/"compose.yaml").read_text())
        self.assertNotIn("image",c["services"]["smarton-db"])
        self.assertIn("SMARTON_PROXY_IMAGE",c["services"]["proxy"]["build"]["args"])

    def test_compose_security_and_release(self):
        import yaml
        c=yaml.safe_load((DEPLOY/"compose.yaml").read_text())
        self.assertEqual(c["networks"]["database"]["internal"],True)
        self.assertNotIn("ports",c["services"]["smarton-db"])
        self.assertNotIn("ports",c["services"]["customer"])
        self.assertEqual(c["services"]["proxy"]["networks"]["edge"]["ipv4_address"],"172.29.241.2")
        self.assertEqual(c["services"]["customer"]["networks"]["edge"]["ipv4_address"],"172.29.241.3")
        self.assertEqual(c["services"]["customer"]["secrets"],["smarton-db-ca.pem",*IDENTITY])
        self.assertIn("oidc_challenge_runtime", RUNTIME)
        self.assertIn("browser_session_runtime", RUNTIME)
        self.assertEqual(len(RUNTIME),10)
        self.assertNotIn("production_grant_issuer", RUNTIME)
        self.assertIn("SMARTON_OIDC_ENABLE",c["services"]["customer"]["environment"])
        self.assertEqual(c["services"]["migrate"]["secrets"],["smarton-db-ca.pem"])
        self.assertEqual(c["services"]["proxy"]["profiles"],["release"])
        self.assertEqual(c["services"]["proxy"]["depends_on"]["customer"]["condition"],"service_healthy")
        self.assertEqual(c["services"]["customer"]["depends_on"]["migrate"]["condition"],"service_completed_successfully")
        self.assertEqual(c["services"]["bootstrap"]["profiles"],["bootstrap"])
        self.assertEqual(c["services"]["onboard"]["profiles"],["operator"])
        self.assertNotIn("ports",c["services"]["onboard"])
        delivery=yaml.safe_load((DEPLOY/"compose.delivery.yaml").read_text())
        worker=yaml.safe_load((DEPLOY/"compose.delivery-worker.yaml").read_text())
        self.assertEqual(worker["services"]["worker"]["profiles"],["delivery-worker"])
        self.assertNotIn("ports",worker["services"]["worker"])
        self.assertNotIn("worker",delivery["services"])
        worker_secrets=worker["services"]["worker"]["secrets"]
        self.assertIn("smarton-ga4-strategy-reader-dsn",worker_secrets)
        self.assertNotIn("smarton-ga4-service-account.json",worker_secrets)
        self.assertNotIn("smarton-ga4-observation-dsn",worker_secrets)
        ga4=yaml.safe_load((DEPLOY/"compose.ga4-readonly.yaml").read_text())
        self.assertEqual(set(ga4["services"]),{"customer"})
        self.assertEqual(set(ga4["services"]["customer"]["secrets"]),{"smarton-ga4-binding.json","smarton-ga4-observation-dsn","smarton-ga4-service-account.json"})
        self.assertEqual(c["services"]["customer"]["environment"]["SMARTON_GA4_ENABLE"],"0")
        self.assertNotIn("smarton-ga4-service-account.json",c["services"]["customer"]["secrets"])
        self.assertEqual(delivery["services"]["customer"]["environment"]["SMARTON_PROVIDER_MODE"],"customer_api_key")
        self.assertIn("127.0.0.1",c["services"]["proxy"]["ports"][0])

if __name__ == "__main__": unittest.main()
