import os,tempfile,unittest
from pathlib import Path
from internal.runtime import provider_openai_a01_signed_mtls_receipt_reviewer as p
from internal.runtime import provider_openai_a01_receipt_reviewer_process as old
from psycopg.conninfo import make_conninfo

class ReviewerProfile(unittest.TestCase):
    def setUp(self):
        self.d=dict(host='127.0.0.1',port='5432',dbname='smarton',user=p.ROLE,password='p'*64,sslmode='verify-full',sslrootcert=str(p.ROOT/p.CA),sslcert=str(p.ROOT/p.CERT),sslkey=str(p.ROOT/p.KEY),connect_timeout='3')
    def raw(self,**kwargs):return make_conninfo(**{**self.d,**kwargs}).encode()
    def test_exact(self):
        self.assertEqual(p.mtls_dsn(self.raw()),self.d)
    def test_wrong_database_and_endpoint(self):
        for change in ({'dbname':old.DATABASE},{'port':'55432'},{'host':'localhost'},{'port':'5433'}):
            with self.assertRaises(Exception):p.mtls_dsn(self.raw(**change))
    def test_no_legacy_or_other_identity(self):
        for change in ({'user':'role_attempt_runtime'},{'sslrootcert':'/run/secrets/'+p.CA},{'sslcert':'/tmp/other.crt'},{'sslkey':'/tmp/other.key'},{'sslmode':'require'},{'password':'short'},{'options':'-c role=snapshot_owner'}):
            with self.assertRaises(Exception):p.mtls_dsn(self.raw(**change))
    def test_all_required(self):
        for k in ('sslcert','sslkey','sslrootcert','port','dbname','password'):
            with self.assertRaises(Exception):p.mtls_dsn(make_conninfo(**{a:b for a,b in self.d.items() if a!=k}).encode())
    def test_historical_profile_unchanged(self):
        self.assertEqual((old.DATABASE,old.ROOT,old.PURPOSE),('smarton_w07_service',Path('/run/secrets'),'disposable-managed-openai-a01-independent-receipt-v1'))
        self.assertNotEqual(p.PURPOSE,old.PURPOSE)
    def test_fd_writeable_rejected(self):
        with tempfile.TemporaryFile() as f:
            f.write(b'x');f.flush()
            with self.assertRaises(Exception):p.root_fd(f.fileno(),100)
    def test_bad_plan_before_identity(self):
        with self.assertRaises(Exception):p.scoped_review(b'{}',b'x')
    def test_uid_and_digest_mandatory(self):
        for uid,digest in ((0,'0'*64),(42042,'0'*64),(p.REVIEWER_UID,'bad')):
            with self.assertRaises(Exception):p.database_config(uid,digest)

if __name__=='__main__':unittest.main()
