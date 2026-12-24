import unittest,json
from dataclasses import replace
from datetime import datetime,timezone,date,timedelta
from internal.connectors.ga4_extended import *
from internal.connectors.marketing_reports import MarketingBinding
from internal.runtime.ga4_extended_repository import ExtendedReports
NOW=int(datetime(2026,12,22,15,tzinfo=timezone.utc).timestamp())
class ExtendedTest(unittest.TestCase):
    def setUp(self):
        self.b=Binding(MarketingBinding('t',GOOGLE,'acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','Europe/Istanbul','EUR',3,8),'s','ga4-approved')
        self.g=Grant('t','s',GOOGLE,'acct',frozenset({'property:read:sessions'}),True,True,NOW+120,8)
        self.ext=AdultReportGrant('t','s','acct',8,3,self.b.inventory.fingerprint,'overview',1,b'a'*32,NOW+90)
        self.token=ScopedToken('x'*24,SCOPE,NOW+3600,'ga4-approved');self.ctx=Context('t','s',True);self.calls=[]
        self.mutator=lambda v:v
    def resolver(self,ref):self.calls.append('token');return self.token
    def wire(self,path,body,token):
        q=json.loads(body);self.calls.append((path,q))
        dims=q.get('dimensions',[]);period=q['dateRanges'][0];a=date.fromisoformat(period['startDate'])
        groups=([None] if len(dims)==1 else ['Direct','Organic Search'] if dims[1]['name']=='sessionDefaultChannelGroup' else [(a+timedelta(days=i)).strftime('%Y%m%d') for i in range(7)])
        row={'metricValues':[{'value':v} for v in ['25','23','21','4.125']]}
        out={'kind':'analyticsData#runReport','dimensionHeaders':dims,'metricHeaders':[{'name':m,'type':'TYPE_FLOAT' if m=='keyEvents' else 'TYPE_INTEGER'} for m in METRICS],
        'rows':[dict(row,dimensionValues=[{'value':x} for x in ('333',g) if x]) for g in groups],
        'metadata':{'timeZone':'Europe/Istanbul','currencyCode':'EUR'}}
        out['rowCount']=len(out['rows']);return json.dumps(self.mutator(out)).encode()
    def client(self):return ReportClient(self.resolver,enabled=True,transport=self.wire,clock=lambda:NOW)
    def run_report(self,kind='overview',**kw):
        grant=replace(self.ext,report=kind)
        return self.client().read(kw.get('ctx',self.ctx),self.b,self.g,kw.get('ext',grant),kind,kw.get('current',lambda:grant))
    def test_all_catalog_exact_compare(self):
        for k,n in [('overview',1),('channels',2),('daily',7)]:
            self.calls=[];r=self.run_report(k);payload=json.loads(r.payload)
            self.assertEqual((r.start,r.end,r.previous_start,r.previous_end),('2026-12-15','2026-12-21','2026-12-08','2026-12-14'))
            self.assertEqual(len(payload['current']),n);self.assertEqual(len(payload['previous']),n)
            self.assertEqual(payload['current'][0]['keyEventsMicros'],4125000)
            self.assertEqual(len(self.calls),3);self.assertNotEqual(r.request_sha[0],r.request_sha[1])
            for path,q in self.calls[1:]:
                self.assertEqual(path,'/v1beta/properties/222:runReport')
                self.assertEqual(q['metrics'],[{'name':m} for m in METRICS])
                self.assertEqual(q['dimensionFilter']['andGroup']['expressions'][0]['filter']['stringFilter']['value'],'333')
    def test_missing_scope_denied_before_token(self):
        for ext in (None,replace(self.ext,subject='other'),replace(self.ext,expires_at=NOW),replace(self.ext,report='daily'),replace(self.ext,adult_only_attestation_sha=b'')):
            self.calls=[]
            with self.assertRaises(ValueError):self.run_report(ext=ext)
            self.assertEqual(self.calls,[])
        with self.assertRaises(ValueError):self.run_report(ctx=Context('t','s',False))
        self.assertEqual(self.calls,[])
    def test_revoke_between_periods(self):
        calls=[]
        def current():
            calls.append(1);return self.ext if len(calls)<=2 else None
        with self.assertRaises(ValueError):self.run_report(current=current)
        self.assertEqual(len(self.calls),2)
    def test_bad_provider_metadata_and_shape(self):
        for mut in (lambda o:dict(o,rowCount=999),lambda o:dict(o,metadata=dict(o['metadata'],subjectToThresholding=True)),lambda o:dict(o,metadata=dict(o['metadata'],dataLossFromOtherRow=True)),lambda o:dict(o,rows=[]),lambda o:dict(o,extra='raw')):
            self.mutator=mut
            with self.assertRaises(ValueError):self.run_report()
    def test_answer_of_another_stream_or_without_one_is_refused(self):
        def first(v):
            def change(o):o['rows'][0]['dimensionValues'][0]=v;return o
            return change
        def last(o):o['rows'][-1]['dimensionValues'][0]={'value':'444'};return o
        def none(o):
            o['dimensionHeaders']=o['dimensionHeaders'][1:]
            for r in o['rows']:r['dimensionValues']=r['dimensionValues'][1:]
            return o
        for kind in ('overview','channels','daily'):
            for change in (first({'value':'444'}),first({'value':'0333'}),first({'value':333}),first('333'),first({}),last,none):
                self.mutator=change;self.calls=[]
                with self.assertRaises(ValueError):self.run_report(kind)
                self.assertEqual(len(self.calls),2) # the first answer already stops the report
            self.mutator=lambda v:v;self.run_report(kind)
            self.assertTrue(all(q['dimensions'][0]=={'name':'streamId'} for _,q in self.calls[-2:]))
    def test_privacy_minimum_and_unknown_label(self):
        def mutate(o):
            o['rows'][0]['metricValues']=[{'value':v} for v in ['3','2','2','0']];return o
        self.mutator=mutate
        with self.assertRaises(ValueError):self.run_report()
        def unknown(o):
            o['rows'][0]['dimensionValues']=[{'value':'333'},{'value':'PII@example.com'}];return o
        self.mutator=unknown
        with self.assertRaises(ValueError):self.run_report('channels')
        def absent(o):
            o['rows'].pop();o['rowCount']-=1;return o
        self.mutator=absent
        with self.assertRaises(ValueError):self.run_report('daily')
    def test_fixture_transport_never_persisted(self):
        def unexpected(*a):raise AssertionError('fixture cannot reach repo')
        repo=ExtendedReports(unexpected,expected_database='x',current_scope=unexpected,client=self.client())
        self.assertIsNone(repo.collect(self.ctx,'overview'));self.assertEqual(self.calls,[])
if __name__=='__main__':unittest.main()
