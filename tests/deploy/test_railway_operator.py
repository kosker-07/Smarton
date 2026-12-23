import base64,sys,unittest,pathlib,tempfile
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/'deploy/smarton'))
import railway_operator as op

class OperatorTest(unittest.TestCase):
    def test_migrate_exact_only(self):
        # Shape-only fixture, never a trusted cert or actual credential.
        env={'SMARTON_RAILWAY_OPERATOR_MODE':'migrate','SMARTON_RAILWAY_DB_HOST':'test-db.railway.internal',
             'SMARTON_RAILWAY_DB_CA_B64':base64.b64encode(b'-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n').decode(),
             'SMARTON_RAILWAY_ROLE_SNAPSHOT_OWNER':'A'*32}
        self.assertEqual(op.validate(env,'migrate')[0],'test-db.railway.internal')
        for k,v in [('SMARTON_RAILWAY_DB_ADMIN_PASSWORD','B'*32),('SMARTON_RAILWAY_ROLE_QUEUE_RUNTIME','B'*32),('PGHOST','x'),('SMARTON_RAILWAY_DB_HOST','public.example.com'),('SMARTON_RAILWAY_DB_CA_B64','bad!'),('SMARTON_RAILWAY_ROLE_SNAPSHOT_OWNER','x')]:
            with self.assertRaises((ValueError,KeyError)):op.validate(dict(env,**{k:v}),'migrate')
    def test_private_exclusive_secret_write(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'secret';op.write(p,b'fixture')
            self.assertEqual(p.stat().st_mode&0o777,0o400)
            with self.assertRaises(FileExistsError):op.write(p,b'x')
            q=pathlib.Path(d)/'symlink';q.symlink_to(p)
            with self.assertRaises(FileExistsError):op.write(q,b'x')
            self.assertEqual(p.read_bytes(),b'fixture')
if __name__=='__main__':unittest.main()
