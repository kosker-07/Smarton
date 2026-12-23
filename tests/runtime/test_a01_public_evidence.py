import unittest,json
from dataclasses import replace
from unittest.mock import Mock
from hashlib import sha256
from internal.runtime.a01_public_evidence import PublicSnapshot,PublicEvidenceReader,WEB,ADS
from internal.skills.role_execution import ExecutionKey

class PublicEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.web=PublicSnapshot(WEB,'https://www.iana.org/domains/reserved',1760000000,'public_educational_content','public_web')
        self.ad=PublicSnapshot(ADS,'https://adstransparency.google.com/',1760000000,'public_ad_observed','google_ads_transparency')
    def test_byte_exact_and_distinct(self):
        expected=b'{"schema":1,"kind":"dated_public_source_snapshot","sourceUrl":"https://www.iana.org/domains/reserved","capturedAtUtcEpoch":1760000000,"observation":"public_educational_content","channel":"public_web","audience":"adult_general_only"}'
        self.assertEqual(self.web.normalized(),expected);self.assertEqual(self.web.digest,sha256(expected).hexdigest())
        self.assertNotEqual(self.web.digest,self.ad.digest);self.assertEqual(json.loads(self.ad.normalized())['audience'],'adult_general_only')
    def test_no_sensitive_url_or_untyped_content(self):
        for u in ('http://www.iana.org/','https://user:secret@www.iana.org/','https://www.iana.org/?token=secret','https://www.iana.org/#private','https://private.local/','https://example.com/','https://127.0.0.1/','https://www.iana.org/a%20b','https://www.iana.org/../admin','https://www.iana.org/a@b'):
            with self.assertRaises(ValueError):replace(self.web,source_url=u).normalized()
        for item in (replace(self.web,observation='<html>'),replace(self.web,observation='target_children'),replace(self.web,channel='prompt'),replace(self.web,captured_at_utc_epoch=True),replace(self.ad,source_url='https://www.iana.org/ads')):
            with self.assertRaises(ValueError):item.normalized()
    def test_invalid_reader_scope_pre_io(self):
        connect=Mock(side_effect=AssertionError('unexpected connection'))
        r=PublicEvidenceReader(connect,expected_database='fixture')
        key=ExecutionKey('Lale','Okur','job','worker',1)
        base=dict(receipt_id='a01-'+'a'*32,kind=WEB,expected_sha=self.web.digest,scope_id='scope',scope_generation=1,job_sha='b'*64)
        for change in ({'scope_generation':True},{'scope_generation':0},{'receipt_id':'unsigned'},{'expected_sha':'bad'},{'kind':'raw_html'},{'scope_id':'../bad'}):
            self.assertIsNone(r.read(key,**{**base,**change}))
        connect.assert_not_called()
    def test_adapter_rejects_wrong_return_bytes(self):
        db=Mock()
        db.autocommit=False;db.info.transaction_status.name='IDLE'
        db.execute.return_value.fetchone.side_effect=[('fixture','a01_source_reader','a01_source_reader',True,True,True),(True,)*7]
        db.execute.return_value.fetchall.return_value=[(WEB,self.web.digest,self.ad.normalized())]
        r=PublicEvidenceReader(lambda:db,expected_database='fixture')
        key=ExecutionKey('Lale','Okur','job','worker',1)
        self.assertIsNone(r.read(key,receipt_id='a01-'+'a'*32,kind=WEB,expected_sha=self.web.digest,scope_id='scope',scope_generation=1,job_sha='b'*64))
if __name__=='__main__':unittest.main()
