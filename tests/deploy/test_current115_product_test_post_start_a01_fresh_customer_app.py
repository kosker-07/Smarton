"""Source-only fresh customer auth profile tests; no actual app or role."""
import inspect,secrets,time,unittest
from dataclasses import fields
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_native_identity import compile_realm,parse_approval,canonical,digest
from internal.runtime.current115_product_test_canonical_binding import parse_binding
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_app as m
from test_current115_product_test_canonical_customer_source import fixture
from test_current115_product_test_native_precursor_source import user,scope

class FreshCustomer(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time());v,_,_,native,self.old=fixture()
        self.old_keys={"old":rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()}
        self.old_key_fingerprints=tuple((k,digest(x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))) for k,x in self.old_keys.items())
        old_policy=self.policy_for(self.old,self.old_keys);v["native_key_policy_sha"]=old_policy;raw=canonical(v)
        self.binding=parse_binding(raw,expected_sha=digest(raw),native=native,identity=self.old,expected_native_policy_sha=old_policy,
            expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=v["scratch_identity_commitment_sha"],now=self.now)
        self.phase=PhaseOne("a"*64,self.binding.digest,"a01",(self.now+90)*1_000_000)
        customer=user("customer");reviewer=user("reviewer")
        realm=compile_realm(customer=customer,reviewer=reviewer,customer_secret=secrets.token_urlsafe(32),reviewer_secret=secrets.token_urlsafe(32))
        value=scope(customer,reviewer,realm,self.now)|dict(identity_db_cluster="2234567890123456790",
            db_cidr="10.234.30.0/28",ui_cidr="10.234.31.0/28",db_ip="10.234.30.2",issuer_db_ip="10.234.30.3",
            issuer_ui_ip="10.234.31.2",app_ui_ip="10.234.31.3",db_ca_sha="a"*64,
            issuer_ca_sha="b"*64,issuer_cert_sha="c"*64,ui_ca_sha="d"*64,ui_cert_sha="e"*64)
        def parse(v):
            raw=canonical(v);return parse_approval(raw,expected_sha=digest(raw),now=self.now)
        self.fresh=parse(value);self.value=value;self.parse=parse
        self.keys={"fresh":rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()}
        self.policy=self.policy_for(self.fresh)
        self.old_tls=tuple((name,self.old.record()[name],ch*64) for name,ch in zip(m.TLS_FIELDS,"67890"))
        self.new_tls=tuple((name,self.fresh.record()[name],ch*64) for name,ch in zip(m.TLS_FIELDS,"abcde"))
        self.args=dict(binding=self.binding,phase1=self.phase,identity=self.fresh,old_identity=self.old,native_policy_sha=self.policy,
            keys=self.keys,old_key_fingerprints=self.old_key_fingerprints,old_tls_fingerprints=self.old_tls,fresh_tls_fingerprints=self.new_tls,
            old_public_until=self.now+60,expires_at=self.now+50,now=self.now)
    def policy_for(self,identity,keys=None):
        i=identity.record();keys=self.keys if keys is None else keys
        return digest(canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=identity.digest,
            issuer=m.ISSUER,audiences=[m.CUSTOMER_AUDIENCE,m.AUDIENCE],subjects=[i["customer_external_sub"],i["reviewer_external_sub"]],
            public={k:digest(x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,x in keys.items()})))
    def test_default_closed_before_resource_or_auth_access(self):
        class Trap:
            def __getattribute__(self,n):raise AssertionError("no actual read")
        kwargs=dict(binding=Trap(),phase1=Trap(),identity=Trap(),old_identity=Trap(),native_policy_sha=Trap(),keys=Trap(),
            issuer_ca=Trap(),issuer_cert=Trap(),customer_client_secret=Trap(),cookie_key=Trap(),expected_material_sha=Trap(),
            old_key_fingerprints=Trap(),old_tls_fingerprints=Trap(),fresh_tls_fingerprints=Trap(),old_public_until=Trap(),expires_at=Trap())
        with self.assertRaises(ValueError):m.PostStartFreshCustomerApp(**kwargs)
        with self.assertRaises(ValueError):m._auth_factories(binding=Trap(),phase1=Trap(),identity=Trap(),native_policy_sha=Trap(),expires_at=Trap(),expected_material_sha=Trap())
    def test_fixed_auth_only_routes_deny_all_request_methods(self):
        args=dict(host=urlsplit(m.CUSTOMER_ORIGIN).hostname,scheme="https",method="GET",body=b"")
        for target,name in (("/login","login"),(m.CURRENT,"current"),(urlsplit(m.CUSTOMER_CALLBACK).path+"?code=x","callback")):
            self.assertEqual(m.auth_route(**args,target=target)[0],name)
        for bad in (dict(target="/request/strategy"),dict(target="/request/status"),dict(target="/"),
                    dict(target="/login?x=1"),dict(target="/login",method="POST"),dict(target="/login",body=b"data"),
                    dict(target="/login",scheme="http"),dict(target="/login",host="wrong.invalid"),
                    dict(target="//wrong.invalid/login")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):m.auth_route(**(args|bad))
    def test_fresh_scope_distinct_old_identity_and_no_extension(self):
        self.assertEqual(m.validate_fresh_scope(**self.args),self.fresh.record())
        for kw in (dict(identity=self.old,native_policy_sha=self.policy_for(self.old)),dict(old_identity=self.fresh),
                   dict(expires_at=self.now+61),dict(native_policy_sha="f"*64),dict(old_public_until=self.now+49)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):m.validate_fresh_scope(**(self.args|kw))
        for drift in (dict(identity_db_cluster=self.old.record()["identity_db_cluster"]),
                      dict(db_cidr=self.old.record()["db_cidr"],db_ip=self.old.record()["db_ip"],issuer_db_ip=self.old.record()["issuer_db_ip"]),
                      dict(customer_external_sub=self.old.record()["customer_external_sub"])):
            i=self.parse(self.value|drift)
            with self.assertRaises(ValueError):m.validate_fresh_scope(**(self.args|dict(identity=i,native_policy_sha=self.policy_for(i))))
        # New approval/kid/encoding cannot hide old public-key reuse.
        reused={"new-kid":next(iter(self.old_keys.values()))}
        for kw in (dict(keys=reused,native_policy_sha=self.policy_for(self.fresh,reused)),
                   dict(old_key_fingerprints=(("wrong-kid",self.old_key_fingerprints[0][1]),)),
                   dict(fresh_tls_fingerprints=((self.new_tls[0][0],self.new_tls[0][1],self.old_tls[0][2]),)+self.new_tls[1:]),
                   dict(fresh_tls_fingerprints=((self.new_tls[0][0],self.old_tls[0][1],self.new_tls[0][2]),)+self.new_tls[1:])):
            with self.subTest(kw=tuple(kw)),self.assertRaises(ValueError):m.validate_fresh_scope(**(self.args|kw))
    def test_exact_four_auth_roles_material_no_requester_or_old_scope(self):
        args=dict(binding=self.binding,phase1=self.phase,identity=self.fresh,native_policy_sha=self.policy,expires_at=self.now+50)
        roles={r:dict(cert_sha="1"*64,key_sha="2"*64,password_sha="3"*64) for r in m.AUTH_ROLES}
        v=dict(purpose=m.MATERIAL_PURPOSE,binding_sha=self.binding.digest,phase1_commitment=self.phase.commitment,
            identity_approval_sha=self.fresh.digest,native_policy_sha=self.policy,expires_at=self.now+50,db_ca_sha="4"*64,client_issuer_dn="CN=fixture",roles=roles)
        def parse(value):
            raw=canonical(value);return m.parse_auth_material(raw,expected_sha=digest(raw),**args)
        self.assertEqual(parse(v),v);self.assertEqual(len(roles),4)
        for bad in (dict(roles=roles|{"customer_strategy_requester":roles["session_resolver"]}),
                    dict(roles={k:x for k,x in roles.items() if k!="session_revoker"}),dict(identity_approval_sha=self.old.digest),
                    dict(expires_at=self.now+51),dict(phase1_commitment="f"*64)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):parse(v|bad)
    def test_actual_adapters_and_hash_only_witness_no_submit(self):
        src=inspect.getsource(m.PostStartFreshCustomerApp)
        for required in ("PostgresAuthorizationChallenges(", "PostgresSessionAuthority(", "AuthorizationCoordinator(", "CustomerCodeExchange(",
                         "self._authority.verify_digest(d)","self._authority.issue(verified,ttl)","self._authority.revoke_digest(self._issued_digest)",
                         "self._observe_authenticated_session(result.session_token)"):
            self.assertIn(required,src)
        for bad in ("CustomerStrategyRequest(", "request_gate", ".ask(", "run_start(", "customer_strategy_requester", "production_dispatch","FreshCustomerWitness(","fresh_customer_session_commitment("):
            self.assertNotIn(bad,src)
        self.assertEqual(tuple(f.name for f in fields(m.FreshCustomerWitness)),
            ("commitment","identity_sha","nonce_sha","session_digest_sha","expires_at","execution_authorized"))

    def test_archived_resolver_eligibility_and_actual_expiry_witness_hold(self):
        self.assertIn("need(ctx.can_submit is True)",inspect.getsource(m.PostStartFreshCustomerApp._context))
        self.assertNotIn("can_submit",inspect.getsource(m.PostStartFreshCustomerApp.handle))
        source=inspect.getsource(m.PostStartFreshCustomerApp.protected_witness)
        self.assertIn("gate();need(False)",source)
        self.assertNotIn("self._issue_ceiling",source)
        self.assertNotIn("return self.",source)
        app=object.__new__(m.PostStartFreshCustomerApp)
        with self.assertRaises(ValueError):app.protected_witness()

if __name__=="__main__":unittest.main(verbosity=2)
