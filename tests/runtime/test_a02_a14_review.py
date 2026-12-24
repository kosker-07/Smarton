import unittest,json,copy
from internal.runtime.a02_a14_review import verify_content,pass_digest,h
class ReviewTests(unittest.TestCase):
    def fixture(self,role):
        kind='A02_market_matrix' if role=='A02' else 'A14_performance_report'
        skill='marketing-customer-research' if role=='A02' else 'marketing-analytics'
        kinds=['adult_audience_aggregate','approved_market_priorities','A01_public_competitor_profile'] if role=='A02' else ['A13_validated_aggregates','campaign_receipts','experiment_definitions']
        classes=['aggregate_adult_need','market_opportunity','market_opportunity'] if role=='A02' else ['observed_metric','matched_period_interpretation','experiment_hypothesis']
        rows=[];items=[]
        for i,(k,c) in enumerate(zip(kinds,classes)):
            content=json.dumps({'kind':k,'fixture':i}).encode();rid='ref-'+str(i)
            rows.append((k,rid,h(content),content,123456))
            items.append({'classification':c,'evidence_ids':[rid],'title':{'tr':'Kanıt','en':'Evidence'},'interpretation':{'tr':'Sınırlı kayıt','en':'Bounded record'}})
        doc={'role':role,'skill':skill,'status':'DRAFT','artifact_state':'DRAFT_REVIEW_REQUIRED','execution_authorized':False,'result_schema_version':2,
             'artifact':{'kind':kind,'items':items,'limitations':[{'tr':'İnceleme','en':'Review'}]}}
        return kind,rows,doc
    def attempt(self,k,rows,doc):
        raw=json.dumps(doc).encode();return verify_content(raw,h(raw),k,rows)
    def test_exact_roles_distinct_proof(self):
        for role in ('A02','A14'):
            k,r,d=self.fixture(role);v=self.attempt(k,r,d)
            self.assertEqual(len(v.source_digests),3)
            self.assertNotEqual(v.parent_sha,v.proof_sha)
            self.assertNotEqual(pass_digest(v,'review-a'),pass_digest(v,'review-b'))
    def test_alias_wrong_source_incomplete_denied(self):
        for role in ('A02','A14'):
            k,r,d=self.fixture(role)
            with self.assertRaises(ValueError):self.attempt(k,[r[0],r[0],r[2]],d)
            wrong=copy.deepcopy(d);wrong['artifact']['items'][0]['evidence_ids']=['ref-1']
            with self.assertRaises(ValueError):self.attempt(k,r,wrong)
            wrong=copy.deepcopy(d);wrong['artifact']['items'].pop()
            with self.assertRaises(ValueError):self.attempt(k,r,wrong)
            wrong=copy.deepcopy(d);wrong['execution_authorized']=True
            with self.assertRaises(ValueError):self.attempt(k,r,wrong)
if __name__=='__main__':unittest.main()
