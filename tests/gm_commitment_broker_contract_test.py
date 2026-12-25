"""Pure contract checks. No enrolled production identity or storage adapter."""
import json
import unittest
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from internal.runtime.gm_commitment_broker_proposal import (
    Commitment, Enrollment, GMCommitmentBrokerProposal, LockedSourceProjection,
    PrivateStoreOwnerGateway, SourceAuthorityGateway, SourceIdentity,
)
from internal.runtime.gm_input_bundle import GMInputSource, bind_gm_sources, _KINDS
from internal.runtime.gm_preclaim import GMScopedProof, _hash_sources
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import Authority, ExecutionKey, REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest


class View(LockedSourceProjection):
    def __init__(self, proof, rows):
        self.current=proof
        self.rows=rows
        self.active=False
    def proof(self):return self.current if self.active else None
    def sources(self):return self.rows if self.active else ()


class Source(SourceAuthorityGateway):
    def __init__(self, view, expected):
        self.view=view
        self.expected=expected
        self.calls=0
    @contextmanager
    def open_locked(self, enrollment):
        self.calls+=1
        if enrollment!=self.expected:raise PermissionError()
        self.view.active=True
        try:yield self.view
        finally:self.view.active=False


class Store(PrivateStoreOwnerGateway):
    def __init__(self, data):
        self.data=data
        self.reads=[]
        self.change_after=None
    def read_exact(self, enrollment, source, projection):
        if not projection.active or source not in enrollment.source_identities:
            raise PermissionError()
        self.reads.append(source)
        result=self.data.get(source.digest)
        if self.change_after==len(self.reads):projection.current=None
        return result


class BrokerContract(unittest.TestCase):
    def setUp(self):
        self.key=ExecutionKey("fictional","viewer","gm-job","gm-actor",1)
        self.scope="scope-gm"
        self.clock=lambda:100
        self.data={}
        rows=[]
        for n,(kind,(_,role)) in enumerate(sorted(_KINDS.items())):
            raw=json.dumps({"synthetic":kind}).encode()
            digest=sha256(raw).hexdigest()
            self.data[digest]=raw
            rows.append(GMInputSource(self.key.tenant,self.key.subject,self.key.job_id,
                self.key.worker_actor,self.scope,kind,"receipt-"+str(n),digest,
                "job-"+str(n) if role else None,1 if role else None,
                "actor-"+str(n) if role else None,None if role else raw,1000,True))
        self.rows=tuple(rows)
        self.binding=bind_gm_sources(self.key,self.scope,lambda *_:self.rows,
            lambda _,d:self.data[d],clock=self.clock,provider="deepseek")
        assert self.binding is not None
        self.auth=Authority(self.key,'GM','marketing-marketing-plan','w10-v1',
            'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30',
            '50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca',
            REVIEWED_MANIFEST,self.binding.role_job,'gm-strategy-v2',self.scope,1,
            'future-hold',1,'operating','USD',10,'deepseek-flash','gpt-primary','deepseek',
            'future-idem',1000,1000,1000,1000,1000,1000,'AUTHORIZED_PILOT',
            True,True,True,True,1,'model_inference','model_inference')
        self.enrollment=Enrollment(self.key,self.scope,'planner','source-approval',
            'owner-approval','storage-approval','deepseek','deepseek-flash','1'*64,
            _hash_sources(self.binding),900,tuple(SourceIdentity(r.kind,r.id,r.digest,
                r.source_job,r.source_generation,r.producer) for r in rows),_digest(self.auth))
        self.proof=GMScopedProof(self.key,self.scope,'PLANNED',self.enrollment.seal,
            self.enrollment.source_tuple,1000)
        self.view=View(self.proof,self.rows)
        self.source=Source(self.view,self.enrollment)
        self.store=Store(self.data)
        self.manifest,self.content=_reviewed()

    def broker(self, **overrides):
        args=dict(enrollment=self.enrollment,projected_authority=self.auth,
            source_gateway=self.source,storage_gateway=self.store,
            manifest=self.manifest,content=self.content,clock=self.clock,enabled=True)
        return GMCommitmentBrokerProposal(**(args|overrides))

    def test_default_off_and_no_adapter(self):
        self.assertIsNone(self.broker(enabled=False).commitment())
        self.assertIsNone(self.broker(storage_gateway=None).commitment())
        self.assertEqual(self.source.calls,0)
        self.assertEqual(self.store.reads,[])

    def test_exact_commitment(self):
        out=self.broker().commitment()
        self.assertIs(type(out),Commitment)
        self.assertFalse(out.execution_authorized)
        self.assertEqual(out.expires_at,900)
        self.assertEqual(set(out.__dict__),{"request_sha256","payload_sha256",
            "projected_authority_sha256","source_tuple_sha256","seal_sha256",
            "expires_at","execution_authorized"})
        self.assertEqual(len(self.store.reads),4)
        self.assertFalse(self.view.active)
        self.assertEqual(self.broker().commitment(),out)

    def test_reject_invalid_enrollment_before_read(self):
        changed=replace(self.enrollment,source_tuple="2"*64)
        self.assertIsNone(self.broker(enrollment=changed).commitment())
        self.assertIsNone(self.broker(projected_authority=replace(self.auth,max_output_tokens=1)).commitment())
        self.assertIsNone(self.broker(enrollment=replace(self.enrollment,planner_principal=self.key.worker_actor)).commitment())
        self.assertEqual(self.source.calls,0)
        self.assertEqual(self.store.reads,[])

    def test_row_mismatch_denied_before_read(self):
        self.view.rows=(replace(self.rows[0],tenant="other"),)+self.rows[1:]
        self.assertIsNone(self.broker().commitment())
        self.assertEqual(self.store.reads,[])

    def test_revocation_during_private_read(self):
        self.store.change_after=1
        self.assertIsNone(self.broker().commitment())
        self.assertEqual(len(self.store.reads),1)
        self.assertFalse(self.view.active)

    def test_missing_and_changed_bytes(self):
        private=next(r for r in self.rows if r.source_job is not None)
        self.data[private.digest]=b"wrong"
        self.assertIsNone(self.broker().commitment())
        self.data.pop(private.digest)
        self.assertIsNone(self.broker().commitment())

    def test_stale_proof(self):
        self.view.current=replace(self.proof,expires_at=899)
        self.assertIsNone(self.broker().commitment())
        self.assertEqual(self.store.reads,[])

if __name__=="__main__":unittest.main()
