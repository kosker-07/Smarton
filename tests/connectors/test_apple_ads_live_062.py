import copy,json,unittest
from dataclasses import replace
from unittest.mock import patch
from internal.connectors.apple_ads_live import *
from internal.connectors.apple_ads_live import _https,_report,_acl,_request
from internal.connectors.marketing_reports import MarketingBinding
from internal.connectors.read_broker import Grant,Decision
from internal.contracts.service import Context

NOW=1798027200
b=MarketingBinding('tenant','apple_ads','internal-account','123456789','987654321','444555666',None,None,None,None,'UTC','USD',2,7)
B=AppleBinding(b,'subject','fixture-secret-ref','40669820')
G=Grant('tenant','subject','apple_ads','internal-account',frozenset({'campaign_group:read:taps'}),True,True,NOW+3600,7)
T=AppleAccessToken('synthetic-only-never-transmitted-token',NOW+3600,'fixture-secret-ref','tenant','subject','internal-account')
def encode(x):return json.dumps(x,separators=(',',':')).encode()
def acl_doc():return {'result':{'acls':[{'adAccount':{'id':123456789,'orgId':40669820,'name':'fixture'},'roles':['API Account Read Only']}]}}
def report_doc(taps=12):
    return {'result':{'rows':[{'metadata':{'id':444555666,'adAccountId':123456789,'promotedObjectType':'APPSTORE_APP','promotedObjectId':'987654321','deleted':False},'totalMetrics':{'taps':taps,'localSpend':{'amount':'0.00','currency':'USD'}}}]},'pagination':{'offset':0,'pageSize':1,'totalCount':1}}
class Tests(unittest.TestCase):
    def fixture(self,acl=None,report=None,authorize=lambda:True):
        calls=[]
        def send(method,path,body,token,account):
            calls.append((method,path,body,account))
            return encode(acl if acl is not None else acl_doc()) if path==ACL else encode(report if report is not None else report_doc())
        client=AppleAdsReportClient(lambda _:T,enabled=True,transport=send,clock=lambda:NOW)
        return client,calls,authorize
    def test_exact_closed_day_one_campaign_read(self):
        c,calls,a=self.fixture();o=c.read(B,G,authorize=a)
        self.assertEqual(o.taps,12);self.assertFalse(c.actual_transport)
        self.assertEqual(calls[0],('GET',ACL,None,None))
        self.assertEqual(calls[1][:2],('POST',REPORT));self.assertEqual(calls[1][3],b.provider_account)
        payload=json.loads(calls[1][2]);self.assertEqual(payload['filters'],[{'field':'campaignId','operator':'EQUALS','value':b.campaign_id}])
        self.assertEqual(payload['timeRange'],{'start':o.day,'end':o.day,'timeZone':'UTC'});self.assertNotIn('granularity',payload['timeRange']);self.assertNotIn('groupBy',payload)
        self.assertEqual(o.binding_sha256,b.fingerprint);self.assertEqual(len(o.acl_sha256),32)
    def test_real_zero_only_from_explicit_row(self):
        c,_,a=self.fixture(report=report_doc(0));self.assertEqual(c.read(B,G,authorize=a).taps,0)
        bad=report_doc();bad['result']['rows']=[];bad['pagination']['totalCount']=0
        c,_,a=self.fixture(report=bad)
        with self.assertRaises(ValueError):c.read(B,G,authorize=a)
    def test_roles_no_admin_or_other_accounts(self):
        for mutate in (lambda x:x['result']['acls'][0]['roles'].append('Admin'),lambda x:x['result']['acls'][0]['adAccount'].update(orgId=42),lambda x:x['result']['acls'].append(copy.deepcopy(x['result']['acls'][0])),lambda x:x['result']['acls'][0]['adAccount'].update(id=True),lambda x:x['result']['acls'][0].update(roles=[])):
            doc=acl_doc();mutate(doc);c,calls,a=self.fixture(acl=doc)
            with self.assertRaises(ValueError):c.read(B,G,authorize=a)
            self.assertEqual(len(calls),1)
    def test_wrong_grant_token_or_disabled_no_request(self):
        for grant in (replace(G,tenant='foreign'),replace(G,subject='other'),replace(G,generation=6),replace(G,active=False),replace(G,membership_active=False),replace(G,expires_at=NOW),replace(G,scopes=frozenset({'write'}))):
            c,calls,a=self.fixture()
            with self.assertRaises(ValueError):c.read(B,grant,authorize=a)
            self.assertEqual(calls,[])
        for token in (replace(T,tenant='foreign'),replace(T,credential_ref='different'),replace(T,expires_at=NOW+1),replace(T,value='bad\n')):
            c,calls,a=self.fixture();c._resolve=lambda _:token
            with self.assertRaises(ValueError):c.read(B,G,authorize=a)
            self.assertEqual(calls,[])
        c,calls,a=self.fixture();c.enabled=False
        with self.assertRaises(ValueError):c.read(B,G,authorize=a)
        self.assertEqual(calls,[])
    def test_source_revoked_between_calls(self):
        n=0
        def gate():
            nonlocal n;n+=1;return n<3
        c,calls,a=self.fixture(authorize=gate)
        with self.assertRaises(ValueError):c.read(B,G,authorize=a)
        self.assertEqual(len(calls),1)
    def test_source_revoked_after_report_no_observation(self):
        n=0
        def gate():
            nonlocal n;n+=1;return n<4
        c,calls,a=self.fixture(authorize=gate)
        with self.assertRaises(ValueError):c.read(B,G,authorize=a)
        self.assertEqual(len(calls),2)
    def test_report_foreign_segmented_paginated_and_bad_counts(self):
        mutations=[lambda x:x['pagination'].update(totalCount=2),lambda x:x['pagination'].update(offset=False),
            lambda x:x['result']['rows'][0]['metadata'].update(adAccountId=55),lambda x:x['result']['rows'][0]['metadata'].update(promotedObjectId='other'),
            lambda x:x['result']['rows'][0]['metadata'].update(countryCode='TR'),lambda x:x['result']['rows'][0]['metadata'].update(promotedObjectType='BUSINESS_BRAND'),
            lambda x:x['result']['rows'][0]['metadata'].update(deleted=True),lambda x:x['result']['rows'][0].update(granularMetrics=[{'taps':1}]),
            lambda x:x['result']['rows'][0]['totalMetrics'].update(taps=True),lambda x:x['result']['rows'][0]['totalMetrics'].update(taps=-1),
            lambda x:x['result']['rows'][0]['totalMetrics'].update(taps=2**53),lambda x:x['result']['rows'][0]['totalMetrics']['localSpend'].update(currency='EUR'),
            lambda x:x['result']['rows'][0]['totalMetrics'].pop('taps'),lambda x:x.update(error={'code':'fixture'}),lambda x:x['result'].update(summary={'grandTotal':{'taps':999}})]
        for mutate in mutations:
            d=report_doc();mutate(d)
            with self.assertRaises(ValueError):_report(encode(d),b)
    def test_duplicate_response_and_no_raw_diagnostics(self):
        with self.assertRaisesRegex(ValueError,'^Apple Ads observation unavailable$'):_report(b'{"result":{},"result":{}}',b)
        with self.assertRaises(ValueError):_report(b'x'*65537,b)
    def test_http_reject_write_or_arbitrary_paths_before_connection(self):
        with patch('internal.connectors.apple_ads_live.http.client.HTTPSConnection') as conn:
            for method,path,data,account in [('POST','/v1/campaigns',b'{}',b.provider_account),('GET','https://evil.invalid',None,None),('POST',ACL,b'{}',b.provider_account),('GET',ACL,None,b.provider_account),('POST',REPORT,b'{}','bad\n')]:
                with self.assertRaises(ValueError):_https(method,path,data,T.value,account)
            conn.assert_not_called()
    def test_injected_fixture_never_customer_disclosure(self):
        c,calls,_=self.fixture()
        broker=AppleAdsLiveBroker(object(),lambda *a:B,c,lambda *a:b'0'*32,source_authorizer=lambda *a:True,clock=lambda:NOW)
        self.assertIs(broker.handle(Context('tenant','subject',True),{}).decision,Decision.UNAVAILABLE)
        self.assertEqual(calls,[])
if __name__=='__main__':unittest.main()
