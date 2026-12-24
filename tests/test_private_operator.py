import contextlib,io,os,sqlite3,tempfile,unittest,json
from unittest.mock import patch,Mock,ANY
from internal.connectors import firebase_private_operator as op
from internal.connectors import firebase_project_live as f
class Test(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory();self.path=self.dir.name+'/state.sqlite3';self.uri='file:'+self.path
        with sqlite3.connect(self.path) as db:
            db.executescript(op.SCHEMA);db.execute('INSERT INTO grant_state VALUES (1,?,?,?,?,?,?,?,?,?,?,?)',('tenant','service','fixture-app-123','1234567890','fixture','a'*64,1,1,2000,1,'b'*64))
        os.chmod(self.path,0o600)
        self.t=f.FirebaseToken('fixture-token-never-real','fixture','a'*64,frozenset({f.SCOPE}),2000,'trusted_service_identity')
        self.raw=json.dumps({'name':'projects/fixture-app-123','projectId':'fixture-app-123','projectNumber':'1234567890','state':'ACTIVE'}).encode()
    def tearDown(self):self.dir.cleanup()
    def resolver(self,ref,principal,presend):
        self.assertEqual((ref,principal),('fixture','a'*64));presend()
        with sqlite3.connect(self.path) as d:self.assertEqual(d.execute('SELECT count(*) FROM attempt').fetchone(),(1,))
        return self.t
    def wire(self,path,token,presend):presend();return self.raw
    def observe(self,resolver=None,clock=lambda:1000):return op._observe(self.uri,resolver or self.resolver,clock=clock)
    def test_fixture_never_commits(self):
        resolver=Mock();wire=Mock();self.assertIsNone(op._observe(self.uri,resolver,clock=lambda:1000,wire=wire));resolver.assert_not_called();wire.assert_not_called();self.assertIsNone(op.inspect(self.uri,now=1000))
    def test_exact_mocked_network_and_current_receipt(self):
        with patch.object(f,'_https',side_effect=self.wire) as wire:
            receipt=self.observe();self.assertIsNotNone(receipt);wire.assert_called_once_with('/v1beta1/projects/1234567890',self.t.value,ANY)
            self.assertIsNone(self.observe());wire.assert_called_once()
        self.assertEqual(op.inspect(self.uri,now=1000)['receiptSha'],receipt);self.assertFalse(op.inspect(self.uri,now=1000)['analyticsVerified']);self.assertIsNone(op.inspect(self.uri,now=1950))
        with sqlite3.connect(self.path) as d:d.execute('UPDATE grant_state SET active=0')
        self.assertIsNone(op.inspect(self.uri,now=1000))
    def test_wrong_principal_or_ambiguous_no_retry(self):
        from dataclasses import replace
        with patch.object(f,'_https') as wire:
            self.assertIsNone(self.observe(lambda ref,principal,presend:(presend(),replace(self.t,principal_sha256='c'*64))[1]));wire.assert_not_called()
            self.assertIsNone(self.observe());wire.assert_not_called()
    def test_revoked_deny_before_token(self):
        with sqlite3.connect(self.path) as d:d.execute('UPDATE grant_state SET active=0')
        key=Mock();self.assertIsNone(self.observe(key));key.assert_not_called()
    def test_cli_inspect_requires_protected_state_no_verify(self):
        with patch.object(op,'STATE',self.path),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(op.main(['inspect']),2);self.assertEqual(json.loads(out.getvalue()),{'state':'NOT_VERIFIED'})
        with patch.object(op,'STATE',self.path),patch.dict(os.environ,{'SMARTON_FIREBASE_PRIVATE_VERIFY':'0'}),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(op.main(['verify']),2)
        self.assertIsNone(op.inspect(self.uri,now=1000))
    def test_monotonic_and_projection(self):
        from internal.connectors.firebase_owner_projection import status
        with sqlite3.connect(self.path) as d:
            with self.assertRaises(sqlite3.IntegrityError):d.execute('UPDATE grant_state SET expires_at=2100')
            d.execute('UPDATE grant_state SET active=0')
            with self.assertRaises(sqlite3.IntegrityError):d.execute('UPDATE grant_state SET active=1')
            d.execute('UPDATE grant_state SET active=1,grant_generation=2')
        self.assertEqual(status(lambda:{'state':'PROJECT_METADATA_VERIFIED','project_id':'secret'},clock=lambda:1000)['state'],'NOT_VERIFIED')
        with patch.object(f,'_https',side_effect=self.wire):self.assertIsNotNone(self.observe())
        self.assertEqual(status(lambda:op.inspect(self.uri,now=1000),clock=lambda:1000)['state'],'PROJECT_METADATA_VERIFIED')
        with sqlite3.connect(self.path) as d:d.execute('UPDATE grant_state SET active=0')
        self.assertEqual(status(lambda:op.inspect(self.uri,now=1000),clock=lambda:1000)['state'],'NOT_VERIFIED')
    def test_no_callback_never_receipt(self):
        with patch.object(f,'_https',side_effect=lambda path,token,presend:self.raw):self.assertIsNone(self.observe())
        self.assertIsNone(op.inspect(self.uri,now=1000))
    def test_duplicate_callback_never_receipt(self):
        def twice(path,token,presend):
            presend()
            try:presend()
            except ValueError:pass
            return self.raw
        with patch.object(f,'_https',side_effect=twice):self.assertIsNone(self.observe())
        self.assertIsNone(op.inspect(self.uri,now=1000))
    def test_actual_transport_boundary_invokes_admission_and_lock(self):
        reply=Mock();reply.status=200;reply.headers.defects=[];reply.getheaders.return_value=[('Content-Type','application/json'),('Content-Length',str(len(self.raw)))];reply.chunked=False;reply.length=len(self.raw);reply.read.return_value=self.raw
        conn=Mock();conn.getresponse.return_value=reply;conn.sock.fileno.return_value=10
        def request(*args,**kw):
            with sqlite3.connect(self.path,timeout=0) as other:
                with self.assertRaises(sqlite3.OperationalError):other.execute('UPDATE grant_state SET active=0')
        conn.request.side_effect=request
        with patch.object(f.http.client,'HTTPSConnection',return_value=conn) as factory,patch.object(f.os,'dup',return_value=11),patch.object(f.socket,'socket'),patch.object(f.threading,'Timer'):
            self.assertIsNotNone(self.observe());factory.assert_called_once();conn.request.assert_called_once_with('GET','/v1beta1/projects/1234567890',None,{'Authorization':'Bearer '+self.t.value,'Accept':'application/json','Accept-Encoding':'identity'})
        self.assertIsNotNone(op.inspect(self.uri,now=1000))
    def test_oauth_grant_headroom_and_no_callback(self):
        with sqlite3.connect(self.path) as d:d.execute('UPDATE grant_state SET expires_at=1025,grant_generation=2')
        resolver=Mock();self.assertIsNone(self.observe(resolver));resolver.assert_not_called()
        with sqlite3.connect(self.path) as d:d.execute('UPDATE grant_state SET expires_at=2000,grant_generation=3')
        with patch.object(f,'_https') as wire:self.assertIsNone(self.observe(lambda *_:self.t));wire.assert_not_called()
    def test_oauth_expiry_during_tls_no_token_request(self):
        ticks=iter([1000,1000,1000,1976])
        def resolve(ref,principal,presend):presend();self.fail('expired OAuth admission sent')
        with patch.object(f,'_https') as wire:self.assertIsNone(self.observe(resolve,lambda:next(ticks)));wire.assert_not_called()
    def test_service_credential_fifo_and_nonregular_denial(self):
        from internal.connectors import firebase_service_account as service
        os.mkfifo(self.dir.name+'/fixture.json',0o400)
        with patch.object(service,'ROOT',self.dir.name):
            with self.assertRaises(ValueError):service.read_private('fixture')
        os.unlink(self.dir.name+'/fixture.json');os.symlink(self.path,self.dir.name+'/fixture.json')
        with patch.object(service,'ROOT',self.dir.name):
            with self.assertRaises(OSError):service.read_private('fixture')
if __name__=='__main__':unittest.main()
