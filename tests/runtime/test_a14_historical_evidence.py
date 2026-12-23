import json,unittest
from copy import deepcopy
from datetime import date,timedelta
from hashlib import sha256
from internal.runtime.a14_historical_evidence import (
    CAMPAIGNS,EXPERIMENTS,normalized,checked,linked,HistoricalEvidenceReader)

def epoch(d):return (d-date(1970,1,1)).days*86400

def sample(today=date(2026,12,23)):
    a=today-timedelta(days=30);b=a+timedelta(days=7);x=b+timedelta(days=3);y=x+timedelta(days=7)
    camp={'recordId':'cmp-'+'1'*32,'version':3,'sourceSHA256':sha256(b'synthetic campaign receipt input').hexdigest(),
        'periodStart':str(a),'periodEndExclusive':str(b),'observedAtEpoch':epoch(b)+60,
        'channel':'google_ads','currency':'USD','spendMinorUnits':1234,'adultCohortSize':500,'impressions':2000,'clicks':120,'conversions':40}
    exp={'recordId':'exp-'+'2'*32,'version':2,'sourceSHA256':sha256(b'synthetic prior registered design').hexdigest(),
        'registeredAtEpoch':epoch(b)+120,'testStart':str(x),'testEndExclusive':str(y),
        'method':'matched_period_adult_aggregate','primaryMetric':'conversion_rate','denominator':'clicks','minimumAdultSample':20,
        'baselineReceiptId':camp['recordId'],'baselineReceiptVersion':camp['version'],'baselineSourceSHA256':camp['sourceSHA256']}
    return camp,exp

class HistoryTests(unittest.TestCase):
    def test_exact_canonical_and_linked(self):
        c,e=sample();cb=normalized(CAMPAIGNS,[c]);eb=normalized(EXPERIMENTS,[e])
        self.assertTrue(checked(CAMPAIGNS,cb));self.assertTrue(checked(EXPERIMENTS,eb));self.assertTrue(linked(cb,eb))
        self.assertFalse(checked(EXPERIMENTS,cb));self.assertFalse(checked(CAMPAIGNS,cb+b' '))
        self.assertFalse(checked(CAMPAIGNS,cb.replace(b'"version":3',b'"version":3,"version":3')))
        second={**c,'recordId':'cmp-'+'0'*32,'sourceSHA256':'a'*64}
        self.assertEqual(normalized(CAMPAIGNS,[c,second]),normalized(CAMPAIGNS,[second,c]))
    def test_exact_field_types_ranges_privacy(self):
        c,e=sample()
        for patch in ({'recordId':'client-email@example.org'},{'version':True},{'sourceSHA256':'0'*64},
            {'spendMinorUnits':-1},{'spendMinorUnits':1.25},{'adultCohortSize':19},{'adultCohortSize':3000},{'impressions':19},{'clicks':1},{'clicks':None,'conversions':0},
            {'clicks':2001},{'conversions':121},{'periodEndExclusive':c['periodStart']},{'channel':'unverified'},
            {'currency':'xxx'},{'childAge':8},{'sourceSHA256':'bbb'},{'observedAtEpoch':-1}):
            with self.subTest(patch=patch),self.assertRaises(ValueError):normalized(CAMPAIGNS,[{**c,**patch}])
        for patch in ({'baselineReceiptId':'cmp-x'},{'baselineReceiptVersion':True},{'minimumAdultSample':19},
            {'denominator':'impressions'},{'registeredAtEpoch':epoch(date.fromisoformat(e['testStart']))+1},{'observedResult':'yes'}):
            with self.subTest(patch=patch),self.assertRaises(ValueError):normalized(EXPERIMENTS,[{**e,**patch}])
        with self.assertRaises(ValueError):normalized(CAMPAIGNS,[c,c])
        with self.assertRaises(ValueError):normalized(CAMPAIGNS,[c,{**c,'recordId':'cmp-'+'9'*32}])
        self.assertTrue(checked(CAMPAIGNS,normalized(CAMPAIGNS,[{**c,'clicks':None,'conversions':None}])))
    def test_version_baseline_and_matched_period(self):
        c,e=sample();cb=normalized(CAMPAIGNS,[c])
        for patch in ({'baselineReceiptVersion':4},{'baselineSourceSHA256':'f'*64},{'baselineReceiptId':'cmp-'+'f'*32},
            {'testEndExclusive':str(date.fromisoformat(e['testEndExclusive'])+timedelta(days=1))},{'minimumAdultSample':121},
            {'registeredAtEpoch':c['observedAtEpoch']-1}):
            self.assertFalse(linked(cb,normalized(EXPERIMENTS,[{**e,**patch}])))
        self.assertFalse(linked(normalized(CAMPAIGNS,[{**c,'clicks':None,'conversions':None}]),normalized(EXPERIMENTS,[e])))
    def test_safe_reader_refuses_invalid_without_connection(self):
        def forbidden():raise AssertionError('must not connect')
        r=HistoricalEvidenceReader(forbidden,expected_database='snapshot_fixture')
        self.assertIsNone(r.read(None,receipt_id='wrong',kind=CAMPAIGNS,expected_sha='a'*64,scope_id='scope',scope_generation=1,job_sha='b'*64))
if __name__=='__main__':unittest.main()
