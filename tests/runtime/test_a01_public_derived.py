import unittest,copy,json
from hashlib import sha256
from unittest.mock import Mock
from internal.runtime.a01_public_derived import verify_public_content,exact_review_pass_digest,A02PublicEvidenceReader,A01ReviewSourceReader,A01PublicProjector
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.skills.role_execution import ExecutionKey

class PublicDerivedTests(unittest.TestCase):
    def setUp(self):
        self.ids=('a01-'+'1'*32,'a01-'+'2'*32)
        web=PublicSnapshot(WEB,'https://www.iana.org/domains/reserved',1760000000,'public_educational_content','public_web')
        ads=PublicSnapshot(ADS,'https://adstransparency.google.com/',1760000000,'public_ad_observed','google_ads_transparency')
        self.sources=dict(zip(self.ids,(web.normalized(),ads.normalized())))
        loc={'tr':'Kamusal gözlem','en':'Public observation'}
        self.doc={'role':'A01','skill':'marketing-competitor-profiling','status':'DRAFT','result_schema_version':2,'artifact_state':'DRAFT_REVIEW_REQUIRED','execution_authorized':False,
          'artifact':{'kind':'A01_competitor_profile','items':[
           {'classification':'public_content','evidence_ids':[self.ids[0]],'title':loc,'interpretation':loc},
           {'classification':'observed_ad','evidence_ids':[self.ids[1]],'title':loc,'interpretation':loc}],
           'limitations':[loc]}}
    def checked(self,doc=None,sources=None):
        raw=json.dumps(doc or self.doc,separators=(',',':')).encode()
        return verify_public_content(raw,sha256(raw).hexdigest(),sources or self.sources)
    def test_exact_proof_and_distinct_pass(self):
        result=self.checked()
        self.assertEqual(result.receipt_ids,self.ids)
        self.assertEqual(result.source_shas,tuple(sha256(self.sources[r]).hexdigest() for r in self.ids))
        self.assertNotEqual(result.proof_sha256,result.artifact_sha256)
        self.assertNotEqual(exact_review_pass_digest(result,'a15-one'),exact_review_pass_digest(result,'a15-two'))
    def test_mislabeling_same_kind_or_inference_denied(self):
        for changes in (
          lambda d:d['artifact']['items'][0].update(classification='public_offer'),
          lambda d:d['artifact']['items'][0].update(classification='inference'),
          lambda d:d['artifact']['items'][0].update(evidence_ids=[self.ids[1]]),
          lambda d:d['artifact']['items'].pop(),
          lambda d:d.update(execution_authorized=True),
          lambda d:d['artifact']['items'][1].update(title={'en':'<html>','tr':'x'})):
            d=copy.deepcopy(self.doc);changes(d)
            with self.assertRaises(Exception):self.checked(d)
    def test_source_identity_and_parent_digest_denied(self):
        raw=json.dumps(self.doc).encode()
        with self.assertRaises(ValueError):verify_public_content(raw,'f'*64,self.sources)
        with self.assertRaises(ValueError):self.checked(sources={self.ids[0]:self.sources[self.ids[0]],self.ids[1]:self.sources[self.ids[0]]})
        with self.assertRaises(ValueError):self.checked(sources={self.ids[0]:self.sources[self.ids[0]],self.ids[1]:self.sources[self.ids[1]]+b' '})
    def test_derived_reader_and_projector_pre_io_deny(self):
        c=Mock(side_effect=AssertionError('unexpected DB'))
        key=ExecutionKey('Lale','Okur','job','actor',1)
        r=A02PublicEvidenceReader(c,expected_database='fixture')
        self.assertIsNone(r.read(key,derived_id='draft-'+'a'*64,digest='a'*64,scope_id='s',scope_generation=1,job_sha='b'*64))
        src=A01ReviewSourceReader(c,expected_database='fixture')
        self.assertIsNone(src.read(key,parent_digest='a'*64,review_actor='actor'))
        proj=A01PublicProjector(c,expected_database='fixture')
        self.assertIsNone(proj.project(key,b'wrong',self.checked()))
        c.assert_not_called()
if __name__=='__main__':unittest.main()
