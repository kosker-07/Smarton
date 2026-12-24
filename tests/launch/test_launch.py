import unittest
from internal.runtime.launch import load_configuration, LaunchConfigurationError, _ROLES, UnconfiguredIdentityRuntime

class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.env={"SMARTON_ORIGIN":"https://example.invalid","SMARTON_DATABASE":"smarton"}
        self.parsed={}
        for role in _ROLES:
            k="dsn-"+role
            self.env["SMARTON_DB_"+role.upper()]=k
            self.parsed[k]={"host":"postgres.example.invalid","port":"5432","dbname":"smarton",
                            "user":role,"password":"fixture-"+role,"sslmode":"verify-full",
                            "sslrootcert":"/etc/ssl/certs/ca-certificates.crt","connect_timeout":"5"}

    def load(self):
        return load_configuration(self.env,lambda s:self.parsed[s])

    def test_complete_redacted_and_immutable(self):
        c=self.load()
        self.assertEqual(c.origin,"https://example.invalid")
        self.assertEqual(set(c.connections),set(_ROLES))
        self.assertEqual(set(_ROLES),{"snapshot_reader","queue_runtime","queue_reviewer","session_resolver","session_issuer","session_revoker","connector_reader","connector_audit"})
        self.assertNotIn("fixture-",repr(c))
        with self.assertRaises(TypeError):
            c.connections[_ROLES[0]]["user"]="owner"

    def test_oidc_enabled_requires_separate_challenge_role(self):
        self.assertFalse(self.load().identity_enabled)
        self.env["SMARTON_OIDC_ENABLE"]="1"
        with self.assertRaises(LaunchConfigurationError):self.load()
        role="oidc_challenge_runtime";key="dsn-"+role
        self.env["SMARTON_DB_"+role.upper()]=key
        self.parsed[key]={**self.parsed["dsn-"+_ROLES[0]],"user":role,"password":"fixture-"+role}
        with self.assertRaises(LaunchConfigurationError):self.load()
        role="browser_session_runtime";key="dsn-"+role
        self.env["SMARTON_DB_"+role.upper()]=key
        self.parsed[key]={**self.parsed["dsn-"+_ROLES[0]],"user":role,"password":"fixture-"+role}
        self.assertTrue(self.load().identity_enabled)
        self.assertIn(role,self.load().connections)
        self.env["SMARTON_OIDC_ENABLE"]="yes"
        with self.assertRaises(LaunchConfigurationError):self.load()

    def test_missing_role_fail_closed(self):
        del self.env["SMARTON_DB_"+_ROLES[0].upper()]
        with self.assertRaisesRegex(LaunchConfigurationError,"configuration unavailable"):
            self.load()

    def test_bad_role_db_and_tls(self):
        p=self.parsed["dsn-"+_ROLES[0]]
        for key,bad in (("user","snapshot_owner"),("dbname","wrong"),("sslmode","require"),
                        ("host","first,second"),("port","0"),("connect_timeout","60"),
                        ("sslrootcert","/tmp/user.pem"),("password","")):
            with self.subTest(key=key):
                saved=p[key];p[key]=bad
                with self.assertRaises(LaunchConfigurationError):self.load()
                p[key]=saved

    def test_never_accept_libpq_override_or_options(self):
        self.env["PGOPTIONS"]="-c role=owner"
        with self.assertRaises(LaunchConfigurationError):self.load()
        del self.env["PGOPTIONS"]
        self.parsed["dsn-"+_ROLES[0]]["service"]="uncontrolled"
        with self.assertRaises(LaunchConfigurationError):self.load()

    def test_cross_role_shared_password_and_db_host_denied(self):
        p=self.parsed["dsn-"+_ROLES[0]]
        p["password"]=self.parsed["dsn-"+_ROLES[1]]["password"]
        with self.assertRaises(LaunchConfigurationError):self.load()
        p["password"]="unique";p["host"]="other.example.invalid"
        with self.assertRaises(LaunchConfigurationError):self.load()

    def test_origin_invalid(self):
        for origin in ("http://example.invalid","https://bad@host.invalid","https://example.invalid/path","https://example.invalid:444"):
            self.env["SMARTON_ORIGIN"]=origin
            with self.assertRaises(LaunchConfigurationError):self.load()

    def test_parser_error_redacted(self):
        with self.assertRaisesRegex(LaunchConfigurationError,"^customer runtime configuration unavailable$"):
            load_configuration(self.env,lambda _:(_ for _ in ()).throw(ValueError("fixture-secret")))

class IdentityHoldTest(unittest.TestCase):
    def test_existing_session_cannot_reach_protected_routes(self):
        calls=[]
        def downstream(env,start):
            calls.append(env["PATH_INFO"]);start("200 OK",[]);return [b"ok"]
        runtime=UnconfiguredIdentityRuntime(downstream)
        for path in ("/v1/jobs","/v1/jobs/status","/v1/snapshots/example/versions/1"):
            res=[]
            body=runtime({"PATH_INFO":path,"QUERY_STRING":"","HTTP_AUTHORIZATION":"Bearer existing"},lambda s,h:res.append((s,h)))
            self.assertEqual(b"".join(body),b"{}")
            self.assertEqual(res[0][0],"503 Service Unavailable")
            self.assertEqual(dict(res[0][1])["Cache-Control"],"no-store")
        self.assertFalse(calls)
        runtime({"PATH_INFO":"/health","QUERY_STRING":""},lambda s,h:None)
        self.assertEqual(calls,["/health"])

if __name__=="__main__":unittest.main()
