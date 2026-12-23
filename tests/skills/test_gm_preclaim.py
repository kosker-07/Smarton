import unittest
from dataclasses import replace
from internal.skills.role_execution import ExecutionKey
from internal.runtime.gm_input_bundle import GMInputBinding
from internal.runtime.gm_preclaim import GMScopedProof,_hash_sources,read_preclaim_proof,reverify_running_proof
class Fixture:
    def __init__(self,planned,running):
        self.planned=planned;self.running=running;self.calls=0
    def proof(self,key,scope,phase):
        if phase=='PLANNED':return self.planned
        self.calls+=1
        return self.running if self.calls==1 or not isinstance(self.running,list) else self.running[-1]
class Test(unittest.TestCase):
    def setUp(self):
        self.key=ExecutionKey('tenant','subject','job','worker',1);self.scope='scope'
        self.binding=GMInputBinding(None,(),tuple((str(i),'id'+str(i),'a'*64) for i in range(6)))
        self.pre=GMScopedProof(self.key,self.scope,'PLANNED','b'*64,_hash_sources(self.binding),100)
        self.running=replace(self.pre,phase='RUNNING',expires_at=90)
    def test_planned(self):
        self.assertEqual(read_preclaim_proof(self.key,self.scope,Fixture(self.pre,self.running),clock=lambda:50),self.pre)
        self.assertIsNone(read_preclaim_proof(self.key,self.scope,Fixture(self.running,self.running),clock=lambda:50))
    def test_exact_running(self):
        self.assertIs(reverify_running_proof(self.pre,self.key,self.scope,Fixture(self.pre,self.running),lambda *_:self.binding,clock=lambda:50),self.binding)
    def test_changed_inputs(self):
        other=replace(self.binding,source_digest_tuple=(*self.binding.source_digest_tuple[:-1],('changed','other','c'*64)))
        self.assertIsNone(reverify_running_proof(self.pre,self.key,self.scope,Fixture(self.pre,self.running),lambda *_:other,clock=lambda:50))
    def test_expired_or_changed_seal(self):
        for proof in (replace(self.running,seal_sha256='c'*64),replace(self.running,expires_at=49),replace(self.running,scope_grant_id='other'),replace(self.running,key=replace(self.key,lease_generation=2)),None):
            self.assertIsNone(reverify_running_proof(self.pre,self.key,self.scope,Fixture(self.pre,proof),lambda *_:self.binding,clock=lambda:50))
    def test_post_binding_revocation(self):
        class Revoked(Fixture):
            def proof(self,key,scope,phase):
                self.calls+=1
                return self.running if self.calls==1 else None
        self.assertIsNone(reverify_running_proof(self.pre,self.key,self.scope,Revoked(self.pre,self.running),lambda *_:self.binding,clock=lambda:50))
    def test_clock_rejects_nan_and_infinite(self):
        for t in (float('nan'),float('inf'),0,True):
            self.assertIsNone(read_preclaim_proof(self.key,self.scope,Fixture(self.pre,self.running),clock=lambda:t))
if __name__=='__main__':unittest.main()
