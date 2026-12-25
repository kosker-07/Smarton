import unittest,json
from dataclasses import replace,asdict
from datetime import datetime,timezone
from unittest.mock import patch
from internal.contracts.service import Context
from internal.connectors.ga4_live import Binding,ScopedToken,GA4ReportClient,GA4LiveBroker,SCOPE,load_live_ga4_factory
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.read_broker import Grant,Decision
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier

NOW=int(datetime(2026,12,22,15,tzinfo=timezone.utc).timestamp())

class LiveGA4Tests(unittest.TestCase):
    def setUp(self):
        self.b=Binding(MarketingBinding("t",GOOGLE,"acct","111","com.fixture.app",None,"222","333",
            "Android","1:111:android:af1200","Europe/Istanbul","EUR",3,8),"s","ga4-approved",1)
        self.g=Grant("t","s",GOOGLE,"acct",frozenset({"property:read:sessions"}),True,True,NOW+120,8)
        self.token=ScopedToken("x"*24,SCOPE,NOW+3600,"ga4-approved")
        self.body={"kind":"analyticsData#runReport","dimensionHeaders":[{"name":"streamId"}],"metricHeaders":[{"name":"sessions","type":"TYPE_INTEGER"}],
          "rows":[{"dimensionValues":[{"value":"333"}],"metricValues":[{"value":"0"}]}],"rowCount":1,"metadata":{"timeZone":"Europe/Istanbul","currencyCode":"EUR"}}
        self.stream={"name":"properties/222/dataStreams/333","type":"ANDROID_APP_DATA_STREAM","androidAppStreamData":{"firebaseAppId":"1:111:android:af1200","packageName":"com.fixture.app"}}
        self.calls=[];self.writes=[];self.audits=[];self.setups=[];self.proofs=[]
        # The fixed HTTPS call of the setup check is replaced inside the test process only.
        gate=patch("internal.connectors.ga4_admin_stream._fixed_get",self.setup_wire);gate.start();self.addCleanup(gate.stop)
        self.ctx=Context("t","s",True,False);self.request={"action":"read_authorized_aggregate","source":GOOGLE,"account":"acct","metric":"sessions"}
    def resolver(self,ref):
        self.calls.append(("resolve",ref));return self.token
    def wire(self,path,body,token,*,before_send=None):
        if before_send is not None and before_send() is not True:raise ValueError()
        self.calls.append(("wire",path,json.loads(body)))
        return json.dumps(self.body).encode()
    def setup_wire(self,path,token,*,before_send):
        if before_send() is not True:raise ValueError()
        self.setups.append(path);return json.dumps(self.stream).encode()
    def verifier(self,allowed=lambda *_:True,**kw):
        return GA4AdminStreamVerifier(lambda ref:self.token,allowed,**{"enabled":True,"clock":lambda:NOW,**kw})
    def client(self,enabled=True):
        return GA4ReportClient(self.resolver,enabled=enabled,transport=self.wire,clock=lambda:NOW)
    def _grant(self,*args):return self.g
    def _audit(self,ctx,decision):self.audits.append(decision);return True
    def receipt(self,*args):self.writes.append(args[3]);self.proofs.append(args[4]);return b"r"*32
    def broker(self,client,writer=None,binding=None,setup=None):
        return GA4LiveBroker(self,lambda *_:binding or self.b,client,writer or self.receipt,source_authorizer=lambda *_:True,setup_verifier=setup or self.verifier(),clock=lambda:NOW)
    def test_exact_real_protocol_fixture(self):
        result=self.client().read(self.b,self.g)
        self.assertEqual(result.sessions,0)
        _,path,body=self.calls[1]
        self.assertEqual(path,"/v1beta/properties/222:runReport")
        self.assertEqual(body["dateRanges"],[{"startDate":"2026-12-21","endDate":"2026-12-21"}])
        self.assertEqual(body["metrics"],[{"name":"sessions"}])
        self.assertEqual(body["dimensions"],[{"name":"streamId"}])
        self.assertEqual(body["dimensionFilter"]["andGroup"]["expressions"][0]["filter"]["stringFilter"]["value"],"333")
        self.assertEqual(len(result.binding_sha256),32)
    def test_no_read_without_an_approval_generation(self):
        for bad in (None,0,True,"1"):
            with self.assertRaises(ValueError):self.client().read(replace(self.b,credential_generation=bad),self.g)
        self.assertEqual(self.calls,[])
    def test_answer_must_name_the_bound_stream(self):
        row=self.body["rows"][0]
        for bad in ([{"value":"444"}],[{"value":333}],[],None,[{"value":"333"},{"value":"333"}]):
            row["dimensionValues"]=bad
            with self.assertRaises(ValueError):self.client().read(self.b,self.g)
        row["dimensionValues"]=[{"value":"333"}]
        for bad in ([],[{"name":"platform"}]):
            self.body["dimensionHeaders"]=bad
            with self.assertRaises(ValueError):self.client().read(self.b,self.g)
        self.body["dimensionHeaders"]=[{"name":"streamId"}];self.assertEqual(self.client().read(self.b,self.g).sessions,0)
    def test_default_disabled_no_credential_lookup(self):
        with self.assertRaises(ValueError):self.client(False).read(self.b,self.g)
        self.assertEqual(self.calls,[])
    def test_private_config_exact_db_and_no_duplicate_json(self):
        cfg={"subject":"s","inventory":asdict(self.b.inventory),"credentialRef":"ga4-mvp-viewer","credentialGeneration":1}
        config_path="/run/secrets/smarton-ga4-binding.json"
        dsn_path="/run/secrets/smarton-ga4-observation-dsn"
        reads=[]
        files={config_path:json.dumps(cfg),dsn_path:"dsn"}
        def reader(path):
            reads.append(path);return files[path]
        values={"host":"db.internal","port":"5432","dbname":"smarton","user":"ga4_observation_writer",
                "password":"unique","sslmode":"verify-full","sslrootcert":"/run/secrets/smarton-db-ca.pem"}
        existing={"connector_reader":{"host":"db.internal","port":"5432","password":"other"}}
        def load(env={"SMARTON_GA4_ENABLE":"1"}):
            return load_live_ga4_factory(env,lambda _:values,lambda **_:None,expected_database="smarton",existing_connections=existing,read_secret=reader)
        self.assertIsNone(load({}));self.assertEqual(reads,[])
        self.assertTrue(callable(load()))
        self.assertEqual(reads,[config_path,dsn_path]) # service account remains unread
        for field,bad in (("host","other-db"),("port","5433"),("password","other")):
            old=values[field];values[field]=bad
            with self.assertRaises(ValueError):load()
            values[field]=old
        files[config_path]=json.dumps(cfg).replace('"subject": "s"','"subject":"outside","subject":"s"')
        with self.assertRaises(ValueError):load()
        files[config_path]=("x"*17000)
        with self.assertRaises(ValueError):load()
        files[config_path]=json.dumps(cfg);files[dsn_path]="x"*4097
        with self.assertRaises(ValueError):load()
    def test_runtime_disabled_ga4_never_falls_back(self):
        from internal.runtime.customer import CustomerRuntime
        class Authority:
            def verify(self,token):return self.ctx if token=="valid" else None
        authority=Authority();authority.ctx=self.ctx
        rt=object.__new__(CustomerRuntime);rt._authority=authority;rt._ga4_live=None
        class Legacy:
            def handle(self,*args):raise AssertionError("legacy fallback")
        rt._broker=Legacy()
        self.assertEqual(rt.read_verified_aggregate("valid",self.request).decision,Decision.UNAVAILABLE)
        self.assertEqual(rt.read_verified_aggregate("bad",self.request).decision,Decision.UNAUTHORIZED)
    def test_bad_grant_never_provider(self):
        for grant in (replace(self.g,tenant="foreign"),replace(self.g,subject="foreign"),replace(self.g,generation=7),
            replace(self.g,active=False),replace(self.g,expires_at=NOW),replace(self.g,scopes=frozenset({"admin"}))):
            with self.assertRaises(ValueError):self.client().read(self.b,grant)
        self.assertEqual(self.calls,[])
    def test_wrong_scope_never_provider(self):
        self.token=replace(self.token,scope="all")
        with self.assertRaises(ValueError):self.client().read(self.b,self.g)
        self.assertEqual(len(self.calls),1)
    def test_injected_fixture_cannot_attest_live(self):
        result=self.broker(self.client()).handle(self.ctx,self.request)
        self.assertEqual(result.decision,Decision.UNAVAILABLE);self.assertEqual(self.calls,[]);self.assertEqual(self.writes,[])
    def test_production_composition_authorization_and_receipt(self):
        # Patch fixed HTTPS implementation only inside unit test process.
        with patch("internal.connectors.ga4_live._https",self.wire):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            r=self.broker(c).handle(self.ctx,self.request)
            self.assertEqual(r.decision,Decision.OK);self.assertEqual(r.data["sessions"],0)
            self.assertEqual(r.data["quality"],"observed_not_final");self.assertEqual(r.data["receiptSha"],(b"r"*32).hex());self.assertEqual(len(self.writes),1)
            denied=self.broker(c,writer=lambda *_:False).handle(self.ctx,self.request)
            self.assertNotEqual(denied.decision,Decision.OK)
            n=len(self.calls)
            for request in ({**self.request,"metric":"eventCount"},{**self.request,"action":"write"},{**self.request,"property":"333"}):
                self.assertNotEqual(self.broker(c).handle(self.ctx,request).decision,Decision.OK)
            self.assertEqual(len(self.calls),n)
    def test_no_report_without_current_setup_proof(self):
        with patch("internal.connectors.ga4_live._https",self.wire):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            def refused(**kw):
                r=self.broker(c,**kw).handle(self.ctx,self.request)
                self.assertNotEqual(r.decision,Decision.OK);self.assertEqual(self.calls,[]);self.assertEqual(self.writes,[])
            refused(setup=self.verifier(enabled=False))
            refused(setup=self.verifier(transport=lambda *_:json.dumps(self.stream).encode())) # a fixture never attests Google
            refused(setup=self.verifier(allowed=lambda *_:False));self.assertEqual(self.setups,[])
            good=self.stream
            for bad in ({**good,"name":"properties/222/dataStreams/444"},{**good,"androidAppStreamData":{**good["androidAppStreamData"],"packageName":"com.other.app"}},{}):
                self.stream=bad;refused()
            self.stream=good;real=GA4AdminStreamVerifier.verify
            for change in ({"binding_sha256":b"x"*32},{"grant_generation":7},{"credential_sha256":b"x"*32},{"credential_generation":2},{"fixed_transport":False},{"response_sha256":b"x"}):
                with patch.object(GA4AdminStreamVerifier,"verify",lambda v,*a:replace(real(v,*a),**change)):refused()
            with self.assertRaises(ValueError):GA4LiveBroker(self,lambda *_:self.b,c,self.receipt,source_authorizer=lambda *_:True,setup_verifier=lambda *_:None)
            with self.assertRaises(TypeError):GA4LiveBroker(self,lambda *_:self.b,c,self.receipt,source_authorizer=lambda *_:True)
    def test_old_proof_reads_but_is_never_stored(self):
        real=GA4AdminStreamVerifier.verify
        with patch("internal.connectors.ga4_live._https",self.wire):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            for at in (NOW-121,NOW+1):
                with patch.object(GA4AdminStreamVerifier,"verify",lambda v,*a:replace(real(v,*a),observed_at=at)):
                    self.assertNotEqual(self.broker(c).handle(self.ctx,self.request).decision,Decision.OK)
            self.assertEqual(self.writes,[])
            self.assertEqual(self.broker(c).handle(self.ctx,self.request).decision,Decision.OK)
            self.assertEqual((len(self.proofs),self.proofs[0].observed_at,self.setups[-1]),(1,NOW,"/v1beta/properties/222/dataStreams/333"))
    def test_right_ended_between_setup_and_report(self):
        state=[True]
        def ends(path,token,*,before_send):
            raw=self.setup_wire(path,token,before_send=before_send);state[0]=False;return raw
        with patch("internal.connectors.ga4_live._https",self.wire),patch("internal.connectors.ga4_admin_stream._fixed_get",ends):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            b=GA4LiveBroker(self,lambda *_:self.b,c,self.receipt,source_authorizer=lambda *_:state[0],setup_verifier=self.verifier(),clock=lambda:NOW)
            self.assertNotEqual(b.handle(self.ctx,self.request).decision,Decision.OK)
        self.assertEqual((len(self.setups),self.calls,self.writes),(1,[],[]))
    def test_no_db_binding_no_provider(self):
        with patch("internal.connectors.ga4_live._https",self.wire):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            broker=GA4LiveBroker(self,lambda *_:self.b,c,self.receipt,source_authorizer=lambda *_:False,setup_verifier=self.verifier(),clock=lambda:NOW)
            self.assertNotEqual(broker.handle(self.ctx,self.request).decision,Decision.OK)
            self.assertEqual(self.calls,[]);self.assertEqual(self.writes,[])
    def test_no_ok_audit_no_receipt(self):
        with patch("internal.connectors.ga4_live._https",self.wire), patch.object(self,"_audit",return_value=False):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            self.assertNotEqual(self.broker(c).handle(self.ctx,self.request).decision,Decision.OK)
            self.assertEqual(self.writes,[])
    def test_grant_revoked_in_flight_denies_and_no_receipt(self):
        def revoked(*args,**kwargs):
            data=self.wire(*args,**kwargs);self.g=replace(self.g,active=False);return data
        with patch("internal.connectors.ga4_live._https",revoked):
            c=GA4ReportClient(self.resolver,enabled=True,clock=lambda:NOW)
            self.assertNotEqual(self.broker(c).handle(self.ctx,self.request).decision,Decision.OK)
            self.assertEqual(self.writes,[])
    def test_metadata_quality_denials(self):
        for key,value in (("subjectToThresholding",True),("samplingMetadatas",[{}]),("dataLossFromOtherRow",True),
            ("schemaRestrictionResponse",{"activeMetricRestrictions":[{}]}),("timeZone","UTC"),("currencyCode","USD")):
            old=self.body["metadata"].copy()
            self.body["metadata"][key]=value
            with self.assertRaises(ValueError):self.client().read(self.b,self.g)
            self.body["metadata"]=old
        self.body["rowCount"]=0
        with self.assertRaises(ValueError):self.client().read(self.b,self.g)
        self.body["rowCount"]=2
        with self.assertRaises(ValueError):self.client().read(self.b,self.g)
    def test_inexact_metric_no_disclosure(self):
        self.body["metricHeaders"]=[{"name":"users","type":"TYPE_INTEGER"}]
        with self.assertRaises(ValueError):self.client().read(self.b,self.g)
if __name__=="__main__":unittest.main()

