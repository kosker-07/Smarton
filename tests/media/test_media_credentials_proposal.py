import unittest,time
from dataclasses import replace
from unittest.mock import Mock
from internal.vault.media_credentials_proposal import *
from internal.vault.media_credentials_proposal import _claim_sha256
from internal.skills.higgsfield_transport import MediaScope,Brief,Record,DispatchPermit,MODEL_VIDEO,_make_binding
from uuid import UUID

class TestMediaVaultProposal(unittest.TestCase):
    def setUp(self):
        self.account=AccountBinding('tenant-one','account-one','a'*64,'b'*64,'c'*64)
        self.loader=Mock(return_value=b'k'*32);self.c=FixtureMediaCipher(key_loader=self.loader,version='fixture-v1',fixture_enabled=True)
        self.scope=MediaScope('tenant-one','subject-one','job-one','intent-one','account-one','A05')
        self.binding=_make_binding(self.scope,Brief(MODEL_VIDEO,'synthetic',5,'9:16'),frozenset({MODEL_VIDEO}),None,3600)
        r=Record(self.scope,self.binding.fingerprint,str(UUID(int=1)),None,'prepared',1)
        self.now=int(time.time()*1000);self.claim=WireClaim(DispatchPermit(r,'submit',self.now+30000,3600,self.now+20000),'worker-one',1,str(UUID(int=33)))
        self.secret=b'CR18-FIXTURE-ONLY:synthetic';self.envelope=self.c.seal(self.account,1,self.secret)
    def row(self,e=None,claim=None):
        e=e or self.envelope;claim=claim or self.claim;a=e.account
        return {'wire':wire_sha256(claim),'claim':_claim_sha256(claim),'grant':'d'*64,'account':a.account_sha256,'evidence':a.account_evidence_sha256,'config':a.configuration_sha256,'ref':e.ref,'generation':e.generation,'version':e.version,'until':self.now+10000,'nonce':e.nonce.hex(),'ciphertext':e.ciphertext.hex()}
    def test_default_off_rejects_without_key_lookup(self):
        c=FixtureMediaCipher(key_loader=self.loader,version='v1');self.loader.reset_mock()
        with self.assertRaises(ValueError):c.seal(self.account,1,self.secret)
        self.loader.assert_not_called()
    def test_nonfixture_credentials_rejected_no_key_lookup(self):
        self.loader.reset_mock()
        with self.assertRaises(ValueError):self.c.seal(self.account,1,b'not-a-fixture-secret')
        self.loader.assert_not_called()
    def test_real_aesgcm_roundtrip_and_random_nonce_and_ref(self):
        e=self.c.seal(self.account,1,self.secret)
        self.assertNotEqual(e.ref,self.envelope.ref);self.assertNotEqual(e.nonce,self.envelope.nonce);self.assertNotIn(self.secret,e.ciphertext)
        self.assertEqual(self.c.open_storage_fixture(self.account,e),self.secret);self.assertNotIn('synthetic',repr(e))
        self.assertEqual(len(envelope_sha256(e)),64);self.assertNotEqual(envelope_sha256(e),envelope_sha256(self.envelope))
    def test_aad_binds_account_proof_configuration_generation_reference(self):
        for a in (replace(self.account,tenant='other'),replace(self.account,account_ref='other'),replace(self.account,account_sha256='f'*64),replace(self.account,account_evidence_sha256='f'*64),replace(self.account,configuration_sha256='f'*64)):
            with self.assertRaises(ValueError):self.c.open_storage_fixture(a,replace(self.envelope,account=a))
        for e in (replace(self.envelope,generation=2),replace(self.envelope,ref='media-ref-'+'0'*32),replace(self.envelope,version='other-v1'),replace(self.envelope,nonce=b'x'*12),replace(self.envelope,ciphertext=self.envelope.ciphertext[:-1]+bytes([self.envelope.ciphertext[-1]^1]))):
            with self.assertRaises(ValueError):self.c.open_storage_fixture(self.account,e)
    def test_wire_binds_scope_worker_lease_revision_and_operation(self):
        base=wire_sha256(self.claim);p=self.claim.permit;r=p.record
        for claim in (replace(self.claim,worker_actor='other'),replace(self.claim,lease_generation=2),replace(self.claim,claim_token=str(UUID(int=44))),replace(self.claim,permit=replace(p,record=replace(r,revision=2))),replace(self.claim,permit=replace(p,record=replace(r,scope=replace(r.scope,tenant='other')))),replace(self.claim,permit=replace(p,retention_seconds=7200)),replace(self.claim,permit=replace(p,record=replace(r,fingerprint='0'*64)))):
            self.assertNotEqual(base,wire_sha256(claim))
        with self.assertRaises(ValueError):wire_sha256(replace(self.claim,permit=replace(p,operation='poll')))
        q=replace(r,request_id=str(UUID(int=2)),state='queued');poll=replace(self.claim,permit=replace(p,record=q,operation='poll'));cancel=replace(poll,permit=replace(poll.permit,operation='cancel'));self.assertNotEqual(wire_sha256(poll),wire_sha256(cancel))
    def test_resolution_exact_scope_wire_account_and_expiry(self):
        row=self.row();v=parse_resolution(self.claim,self.account,row,now_ms=self.now);self.assertEqual(self.c.open_storage_fixture(self.account,v.envelope),self.secret)
        for k,value in (('wire','f'*64),('account','f'*64),('evidence','f'*64),('config','f'*64),('grant','bad'),('until',self.now),('until',self.now+21000),('generation',True),('nonce','bad'),('ciphertext','0')):
            with self.assertRaises(ValueError):parse_resolution(self.claim,self.account,{**row,k:value},now_ms=self.now)
        with self.assertRaises(ValueError):parse_resolution(self.claim,replace(self.account,tenant='other'),row,now_ms=self.now)
    def test_presend_requires_exact_metadata_and_current_generation(self):
        row=self.row();b=parse_resolution(self.claim,self.account,row,now_ms=self.now);meta={k:v for k,v in row.items() if k not in ('nonce','ciphertext')}
        self.assertTrue(match_presend(b,meta,now_ms=self.now))
        for k,value in (('generation',2),('ref','media-ref-'+'f'*32),('config','f'*64),('grant','f'*64),('account','f'*64),('wire','f'*64),('until',self.now+10001)):
            self.assertFalse(match_presend(b,{**meta,k:value},now_ms=self.now))
        self.assertFalse(match_presend(b,meta,now_ms=meta['until']));self.assertFalse(match_presend(b,row,now_ms=self.now))
    def test_direct_cross_tenant_account_binding_never_matches_or_decrypts(self):
        for other in (replace(self.account,tenant='other'),replace(self.account,account_ref='other')):
            env=self.c.seal(other,1,self.secret)
            row=self.row(env);meta={k:v for k,v in row.items() if k not in ('nonce','ciphertext')}
            forged=ResolvedBinding(self.claim,env,meta['wire'],meta['grant'],meta['until'])
            self.loader.reset_mock();self.assertFalse(match_presend(forged,meta,now_ms=self.now))
            with self.assertRaises(ValueError):self.c.release_fixture_after_presend(other,forged,meta,now_ms=self.now)
            self.loader.assert_not_called()
    def test_malformed_nested_record_scope_and_permit_are_fail_closed(self):
        p=self.claim.permit;r=p.record
        row=self.row();meta={k:v for k,v in row.items() if k not in ('nonce','ciphertext')}
        for claim in (replace(self.claim,claim_token=None),replace(self.claim,permit=None),replace(self.claim,permit=replace(p,record=None)),replace(self.claim,permit=replace(p,record=replace(r,scope=None))),replace(self.claim,permit=replace(p,record=replace(r,scope=replace(r.scope,role=[])))),replace(self.claim,permit=replace(p,operation=[]))):
            with self.assertRaises(ValueError):wire_sha256(claim)
            with self.assertRaises(ValueError):parse_resolution(claim,self.account,row,now_ms=self.now)
            forged=ResolvedBinding(claim,self.envelope,meta['wire'],meta['grant'],meta['until']);self.assertFalse(match_presend(forged,meta,now_ms=self.now))
    def test_release_fixture_needs_exact_postcommit_metadata_without_key_lookup_on_denial(self):
        row=self.row();b=parse_resolution(self.claim,self.account,row,now_ms=self.now);meta={k:v for k,v in row.items() if k not in ('nonce','ciphertext')}
        for denied in (None,{},row,{**meta,'generation':2},{**meta,'generation':True},{**meta,'wire':'f'*64},{**meta,'account':False}):
            self.loader.reset_mock()
            with self.assertRaises(ValueError):self.c.release_fixture_after_presend(self.account,b,denied,now_ms=self.now)
            self.loader.assert_not_called()
        self.loader.reset_mock()
        with self.assertRaises(ValueError):self.c.release_fixture_after_presend(self.account,b,meta,now_ms=meta['until'])
        self.loader.assert_not_called()
        self.assertEqual(self.c.release_fixture_after_presend(self.account,b,meta,now_ms=self.now),self.secret);self.loader.assert_called_once_with('fixture-v1')
    def test_previous_token_metadata_never_matches_same_record_rev_operation(self):
        row=self.row();b=parse_resolution(self.claim,self.account,row,now_ms=self.now);old={k:v for k,v in row.items() if k not in ('nonce','ciphertext')}
        c2=replace(self.claim,claim_token=str(UUID(int=77)));row2=self.row(claim=c2);b2=parse_resolution(c2,self.account,row2,now_ms=self.now)
        self.assertNotEqual(b.wire_sha256,b2.wire_sha256);self.assertFalse(match_presend(b2,old,now_ms=self.now))
        forged={**old,'wire':b2.wire_sha256};self.loader.reset_mock()
        with self.assertRaises(ValueError):self.c.release_fixture_after_presend(self.account,b2,forged,now_ms=self.now)
        self.loader.assert_not_called()
        with self.assertRaises(ValueError):parse_resolution(c2,self.account,{**row,'wire':b2.wire_sha256},now_ms=self.now)

if __name__=='__main__':unittest.main()
