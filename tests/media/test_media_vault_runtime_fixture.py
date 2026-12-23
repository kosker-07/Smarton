import unittest,time,threading,os
from dataclasses import replace
from unittest.mock import Mock,patch
from uuid import UUID
from internal.skills.media_vault_runtime_fixture import *
from internal.skills.higgsfield_transport import Brief,Record,MODEL_VIDEO,HOST,_make_binding,WireReply
from internal.skills.higgsfield_https_fixture import FIXTURE_SCOPE,FIXTURE_HOST,FIXTURE_BODY,FIXTURE_AUTHORIZATION
from internal.vault.media_credentials_proposal import _claim_sha256
from test_higgsfield_https_fixture import Server,ephemeral_tls
from test_higgsfield_transport import body

class ControlledRuntime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.ctx,cls.ca=ephemeral_tls(FIXTURE_HOST)
    def setUp(self):
        guard=patch.dict(os.environ,{k:'yes' for k in ('SMARTON_CR18_DISPOSABLE_ONLY','SMARTON_CR18_VAULT_FIXTURE_ONLY','SMARTON_CR18_RUNTIME_ONLY')});guard.start();self.addCleanup(guard.stop)
        s=FIXTURE_SCOPE;self.account=AccountBinding(s.tenant,s.account_ref,'a'*64,'c'*64,'d'*64)
        self.loader=Mock(return_value=b'k'*32);self.cipher=FixtureMediaCipher(key_loader=self.loader,version='fixture-v1',fixture_enabled=True)
        self.env=self.cipher.seal(self.account,1,FIXTURE_TOKEN);self.loader.reset_mock()
        self.repo=FixtureVaultRepository(account=self.account,cipher=self.cipher,fixture_enabled=True,runtime=Mock(side_effect=AssertionError('not real PG fixture')),expected_database='smarton_w07_service',expected_tls_ca='/fixture',scope=s,worker_actor='worker-one',lease_generation=1,seal_locator=Mock())
        b=_make_binding(s,Brief(MODEL_VIDEO,'CR18 synthetic fixture only',5,'9:16'),frozenset({MODEL_VIDEO}),None,3600)
        r=Record(s,b.fingerprint,str(UUID(int=1)),None,'prepared',1);now=int(time.time()*1000)
        self.permit=DispatchPermit(r,'submit',now+5000,3600,now+5000);self.claim=WireClaim(self.permit,'worker-one',1,str(UUID(int=33)))
        self.repo._claims[self.repo._claim_key(r)]=(self.claim.claim_token,self.permit)
        a=self.account;e=self.env
        self.meta={'wire':wire_sha256(self.claim),'claim':_claim_sha256(self.claim),'grant':'e'*64,'account':a.account_sha256,'evidence':a.account_evidence_sha256,'config':a.configuration_sha256,'ref':e.ref,'generation':e.generation,'version':e.version,'until':now+4500}
        self.row={**self.meta,'nonce':e.nonce.hex(),'ciphertext':e.ciphertext.hex()}
    def server(self):
        srv=Server(self.ctx,reply=WireReply(200,body()));self.addCleanup(srv.finish);return srv
    def exchange(self,srv):
        t=FixtureVaultTransport(repository=self.repo,fixture_port=srv.port,fixture_ca_pem=self.ca,fixture_enabled=True)
        h={'Content-Type':'application/json','Idempotency-Key':self.permit.record.idempotency_key,'Hf-Expires-After':'3600'}
        return t,lambda:t(FIXTURE_SCOPE,'POST',HOST+'/'+MODEL_VIDEO,h,FIXTURE_BODY,self.permit,self.repo.presend)
    def test_committed_fixture_metadata_then_aes_then_actual_tls(self):
        srv=self.server();t,call=self.exchange(srv);events=[]
        def db(claim,op):
            self.assertEqual(claim,self.claim);self.loader.assert_not_called();self.assertEqual(srv.data,b'');events.append(op);return self.row if op=='resolve' else self.meta
        with patch.object(self.repo,'_vault_call',side_effect=db):self.assertEqual(call().status,200)
        srv.finish();self.assertEqual(events,['resolve','consume']);self.loader.assert_called_once();self.assertIn(FIXTURE_AUTHORIZATION.encode(),srv.data);self.assertNotIn(FIXTURE_TOKEN,srv.data);self.assertFalse(self.repo.presend(self.permit))
        with self.assertRaises(ValueError):call()
    def test_null_consume_and_changed_generation_no_decrypt_no_http(self):
        for m in (None,{**self.meta,'generation':2}):
            # fresh claim for each subtest (actual one-shot behavior retained)
            self.setUp();srv=self.server();_,call=self.exchange(srv)
            with patch.object(self.repo,'_vault_call',side_effect=[self.row,m]) as db:
                with self.assertRaises(TimeoutError):call()
                self.assertEqual(db.call_count,2)
            srv.finish();self.loader.assert_not_called();self.assertEqual(srv.data,b'');self.assertFalse(self.repo.presend(self.permit))
    def test_resolve_ambiguous_no_retry_no_decrypt(self):
        srv=self.server();_,call=self.exchange(srv)
        with patch.object(self.repo,'_vault_call',side_effect=RuntimeError('hidden credential data')) as db:
            with self.assertRaisesRegex(TimeoutError,'transport_unconfirmed'):call()
            deadline=ExchangeDeadline(time.monotonic()+1,time.time()+1,threading.Event())
            with self.assertRaisesRegex(ValueError,'media_fixture_denied'):self.repo._resolve_and_consume_fixture(self.permit,deadline)
            self.assertEqual(db.call_count,1)
        srv.finish();self.loader.assert_not_called();self.assertEqual(srv.data,b'')
    def test_direct_presend_and_wrong_scope_denied(self):
        self.assertFalse(self.repo.presend(self.permit));wrong=replace(self.permit,record=replace(self.permit.record,scope=replace(FIXTURE_SCOPE,tenant='other')))
        with patch.object(self.repo,'_vault_call') as db:
            with self.assertRaises(ValueError):self.repo._resolve_and_consume_fixture(wrong,ExchangeDeadline(time.monotonic()+1,time.time()+1,threading.Event()))
            db.assert_not_called()
    def test_expired_after_committed_consume_denies_decryption_and_local_proof(self):
        abandon=threading.Event();deadline=ExchangeDeadline(time.monotonic()+1,time.time()+1,abandon)
        def db(claim,op):
            if op=='resolve':return self.row
            abandon.set();return self.meta
        with patch.object(self.repo,'_vault_call',side_effect=db) as db_call:
            with self.assertRaisesRegex(ValueError,'media_fixture_denied'):self.repo._resolve_and_consume_fixture(self.permit,deadline)
            self.assertEqual(db_call.call_count,2)
        self.loader.assert_not_called();self.assertFalse(self.repo.presend(self.permit))
    def test_wrong_tls_never_touches_db_or_key(self):
        other,ca=ephemeral_tls('wrong.fixture.invalid');srv=Server(other,reply=WireReply(200,body()));self.addCleanup(srv.finish)
        t=FixtureVaultTransport(repository=self.repo,fixture_port=srv.port,fixture_ca_pem=ca,fixture_enabled=True)
        h={'Content-Type':'application/json','Idempotency-Key':self.permit.record.idempotency_key,'Hf-Expires-After':'3600'}
        with patch.object(self.repo,'_vault_call') as db:
            with self.assertRaises(TimeoutError):t(FIXTURE_SCOPE,'POST',HOST+'/'+MODEL_VIDEO,h,FIXTURE_BODY,self.permit,self.repo.presend)
            db.assert_not_called()
        srv.finish();self.assertEqual(srv.data,b'');self.loader.assert_not_called()
    def test_after_resolver_abandon_never_exposes_or_reuses_public_proof(self):
        srv=self.server();_,call=self.exchange(srv);original=self.repo._resolve_and_consume_fixture
        def canceled(permit,deadline):
            c=original(permit,deadline)
            self.assertFalse(self.repo.presend(permit))
            deadline.abandoned.set();return c
        with patch.object(self.repo,'_vault_call',side_effect=[self.row,self.meta]) as db,patch.object(self.repo,'_resolve_and_consume_fixture',side_effect=canceled):
            with self.assertRaises(TimeoutError):call()
            self.assertEqual(db.call_count,2)
        srv.finish();self.assertEqual(srv.data,b'');self.assertFalse(self.repo.presend(self.permit))
    def test_missing_fixture_env_and_wrong_database_denied_before_connection(self):
        params=dict(account=self.account,cipher=self.cipher,fixture_enabled=True,runtime=Mock(),expected_database='smarton_w07_service',expected_tls_ca='/fixture',scope=FIXTURE_SCOPE,worker_actor='worker-one',lease_generation=1,seal_locator=Mock())
        with patch.dict(os.environ,{'SMARTON_CR18_RUNTIME_ONLY':'no'}):
            with self.assertRaises(ValueError):FixtureVaultRepository(**params)
        with self.assertRaises(ValueError):FixtureVaultRepository(**{**params,'expected_database':'production'})
        params['runtime'].assert_not_called()
