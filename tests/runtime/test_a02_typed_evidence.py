import unittest,json
from unittest.mock import MagicMock,Mock
from dataclasses import replace
from hashlib import sha256
from internal.runtime.a02_typed_evidence import AdultAggregate,MarketPriorities,A02EvidenceReader,AGGREGATE,MARKET,reconstruct,_PINS,_SIG,_BIND
from internal.skills.role_execution import ExecutionKey

class TypedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.a=AdultAggregate(345600,100,'learning_support',30,False)
        self.s=AdultAggregate(950400,100,'teacher_resources',None,True)
        self.p=MarketPriorities(1760000000,'TR','EU','adult_awareness','organic_search','high')
        self.key=ExecutionKey('Lale','Okur','job','worker',1)
    def params(self,d=None,kind=AGGREGATE):
        return dict(receipt_id='a02-'+'a'*32,kind=kind,expected_sha=(d or self.a).digest,scope_id='scope',scope_generation=1,job_sha='b'*64)
    def test_exact_aggregate_and_suppression_bytes(self):
        expected=b'{"schema":1,"kind":"adult_audience_aggregate","audience":"adult_verified_only","periodStartUtcEpoch":345600,"periodEndUtcEpoch":950400,"adultSampleCount":100,"needCategory":"learning_support","needCount":30,"suppressed":false,"minimumCellCount":20}'
        self.assertEqual(self.a.normalized(),expected);self.assertEqual(self.a.digest,sha256(expected).hexdigest())
        self.assertEqual(reconstruct(expected,AGGREGATE),self.a)
        self.assertIn(b'"needCount":null,"suppressed":true',self.s.normalized())
        self.assertEqual(reconstruct(self.s.normalized(),AGGREGATE),self.s)
    def test_low_and_complementary_cells_never_leak_counts(self):
        for change in (
            dict(adult_sample_count=39),dict(need_count=19),dict(need_count=81),
            dict(need_count=30,suppressed=True),dict(need_count=None,suppressed=False),
            dict(need_count=True),dict(adult_sample_count=True),dict(suppressed=0),
            dict(need_count=10**40),dict(period_start_utc_epoch=345601),
            dict(period_start_utc_epoch=True),dict(need_category='child_interest'),
            dict(need_category='political_profile'),dict(need_category='person@example.com')):
            with self.subTest(change=change),self.assertRaises(ValueError):replace(self.a,**change).normalized()
        self.assertEqual(json.loads(replace(self.a,need_count=20).normalized())['needCount'],20)
        self.assertEqual(json.loads(replace(self.a,need_count=80).normalized())['needCount'],80)
    def test_market_priorities_exact_separate_owner_artifact(self):
        expected=b'{"schema":1,"kind":"approved_market_priorities","audience":"adult_only","effectiveAtUtcEpoch":1760000000,"primaryMarket":"TR","secondaryMarket":"EU","objective":"adult_awareness","channel":"organic_search","priority":"high","executionAuthorized":false}'
        self.assertEqual(self.p.normalized(),expected);self.assertNotEqual(self.p.digest,self.a.digest)
        self.assertEqual(reconstruct(expected,MARKET),self.p)
        self.assertIn(b'"secondaryMarket":null',replace(self.p,secondary_market=None).normalized())
        for change in (dict(primary_market='person@example.com'),dict(secondary_market='TR'),dict(primary_market='GLOBAL'),dict(channel='paid_search'),dict(objective='child_targeting'),dict(priority='urgent execute'),dict(effective_at_utc_epoch=False)):
            with self.subTest(change=change),self.assertRaises(ValueError):replace(self.p,**change).normalized()
    def test_reconstruct_does_not_accept_extra_fields_duplicates_scope_changes_or_alias(self):
        for raw in (
            self.a.normalized().replace(b'"audience":"adult_verified_only"',b'"audience":"children"'),
            self.a.normalized().replace(b'"schema":1',b'"schema":1,"schema":1'),
            self.a.normalized().replace(b'"schema":1',b'"schema":1,"name":"someone"'),
            self.a.normalized().replace(b'"minimumCellCount":20',b'"minimumCellCount":1'),
            self.a.normalized().replace(b'"periodEndUtcEpoch":950400',b'"periodEndUtcEpoch":950401'),
            self.a.normalized().replace(b'"adultSampleCount":100',b'"adultSampleCount":100.0')):
            with self.assertRaises(ValueError):reconstruct(raw,AGGREGATE)
        with self.assertRaises((ValueError,KeyError)):reconstruct(self.a.normalized(),MARKET)
        with self.assertRaises(ValueError):reconstruct(self.p.normalized().replace(b'"executionAuthorized":false',b'"executionAuthorized":true'),MARKET)
    def test_invalid_reader_scope_pre_io(self):
        connect=Mock(side_effect=AssertionError('unexpected connection'))
        r=A02EvidenceReader(connect,expected_database='fixture')
        for change in ({'scope_generation':True},{'scope_generation':0},{'receipt_id':'a01-'+'a'*32},{'expected_sha':'bad'},{'kind':'A01_public_competitor_profile'},{'scope_id':'../bad'}):
            self.assertIsNone(r.read(self.key,**{**self.params(),**change}))
        connect.assert_not_called()
    def db_fixture(self,rows,*,acl=None,helper=None,force=None):
        db=MagicMock();db.autocommit=False;db.info.transaction_status.name='IDLE'
        db.execute.return_value.fetchone.side_effect=[('fixture','a02_source_reader','a02_source_reader',True,True,True),
          acl if acl is not None else (True,)*7+(_PINS[_SIG],),
          helper if helper is not None else (True,)*5+(_PINS[_BIND],),force if force is not None else (True,)]
        db.execute.return_value.fetchall.return_value=rows
        return db
    def test_exact_read_artifact_provenance_and_scope(self):
        for d,k,provenance in ((self.a,AGGREGATE,'AUTHORIZED_AGGREGATE'),(self.s,AGGREGATE,'AUTHORIZED_AGGREGATE'),(self.p,MARKET,'OWNER_POLICY')):
            db=self.db_fixture([(k,d.digest,d.normalized())])
            r=A02EvidenceReader(lambda:db,expected_database='fixture')
            ref,evidence=r.read(self.key,**self.params(d,k))
            self.assertEqual((ref.tenant,ref.kind,ref.provenance,ref.digest,ref.producer_role,ref.verified),('Lale',k,provenance,d.digest,None,True))
            self.assertEqual((evidence.content,evidence.approved_provider,evidence.model_input_authorized),(d.normalized(),'openai',True))
            last=db.execute.call_args.args[1]
            self.assertEqual(last,('Lale','Okur','a02-'+'a'*32,'job','worker',1,'scope',1,'b'*64,k,d.digest))
    def test_reader_fences_catalog_tampering_and_wrong_result(self):
        good=(AGGREGATE,self.a.digest,self.a.normalized())
        for db in (
            self.db_fixture([good],acl=(True,)*7+('f'*64,)),self.db_fixture([good],helper=(True,)*5+('f'*64,)),
            self.db_fixture([good],force=(False,)),self.db_fixture([good,good]),
            self.db_fixture([(AGGREGATE,self.a.digest,self.p.normalized())]),self.db_fixture([(MARKET,self.a.digest,self.a.normalized())])):
            self.assertIsNone(A02EvidenceReader(lambda:db,expected_database='fixture').read(self.key,**self.params()))

if __name__=='__main__':unittest.main()
