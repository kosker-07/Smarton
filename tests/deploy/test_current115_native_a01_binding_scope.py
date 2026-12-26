"""Synthetic parser tests only; no DB, credentials, activation or provider."""
import hashlib
import json
import unittest
from ipaddress import IPv4Network
from internal.runtime.current115_native_a01_endpoint_profile import NativeApproval,SCOPE
from internal.runtime.current115_native_a01_binding_scope import parse_binding,PURPOSE,PLAN,FIELDS

NOW=100000
def sha(x):return hashlib.sha256(x).hexdigest()
def raw(v):return (json.dumps(v,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
class BindingScope(unittest.TestCase):
    def setUp(self):
        req="a"*48
        self.approval=NativeApproval("b"*64,"12345678901234567890","c"*64,PLAN,IPv4Network("10.42.0.0/24"),sha(req.encode()),NOW+100)
        self.doc=dict(purpose=PURPOSE,native_approval_sha="b"*64,profile_scope=SCOPE,
            cluster_identifier=self.approval.cluster_identifier,journal_sha="c"*64,profile_plan_sha=PLAN,
            native_request_sha=self.approval.native_request_sha256,tenant_id="tenant-1",subject="customer-1",request_key=req,
            job_id="d"*48,worker_actor="worker-1",generation=1,epoch=1,request_sha="e"*64,payload_sha="f"*64,
            configuration_sha="1"*64,manifest_sha="2"*64,launch_sha="3"*64,owner_actor="owner-1",
            operator_actor="operator-1",launch_reviewer_actor="reviewer-1",operator_approval_until=NOW+80,
            expires_at=NOW+40,fixture_only=True)
        self.observed={k:self.doc[k] for k in FIELDS-{"purpose","expires_at","operator_approval_until"}}
    def invoke(self,doc=None,**overrides):
        content=raw(self.doc if doc is None else doc)
        args=dict(expected_sha256=sha(content),native_approval=self.approval,observed=self.observed,now=NOW,lease_until=NOW+50,launch_until=NOW+45)
        args.update(overrides);return parse_binding(content,**args)
    def test_exact(self):
        candidate=self.invoke();self.assertEqual(candidate.canonical_record,raw(self.doc))
        self.assertNotIn("tenant-1",repr(candidate))
    def test_wrong_fields(self):
        for k,x in {"purpose":"claim-only","native_approval_sha":"4"*64,"profile_scope":"other","cluster_identifier":"9"*20,
            "journal_sha":"0"*64,"profile_plan_sha":"4"*64,"native_request_sha":"5"*64,"request_key":"b"*48,
            "tenant_id":"other","subject":"other","job_id":"e"*48,"worker_actor":"other","request_sha":"4"*64,
            "payload_sha":"4"*64,"configuration_sha":"4"*64,"manifest_sha":"4"*64,"launch_sha":"4"*64,
            "owner_actor":"other","operator_actor":"other","launch_reviewer_actor":"owner-1","generation":True,
            "epoch":0,"fixture_only":False,"expires_at":None,"operator_approval_until":NOW+101}.items():
            with self.subTest(k=k),self.assertRaises(ValueError):self.invoke(dict(self.doc,**{k:x}))
    def test_time_and_independent_observation(self):
        for kw in (dict(now=NOW+40),dict(lease_until=NOW+39),dict(launch_until=NOW+39),
                   dict(observed=dict(self.observed,manifest_sha="7"*64)),dict(observed=dict(self.observed,epoch=True)),
                   dict(expected_sha256="9"*64)):
            with self.subTest(),self.assertRaises(ValueError):self.invoke(**kw)
        for doc in (dict(self.doc,expires_at=NOW+81),dict(self.doc,extra=1)):
            with self.assertRaises(ValueError):self.invoke(doc)
    def test_noncanonical_duplicate(self):
        for content in (raw(self.doc).replace(b'{"',b'{ "'),raw(self.doc).replace(b'"epoch":1',b'"epoch":1,"epoch":1')):
            with self.assertRaises(ValueError):parse_binding(content,expected_sha256=sha(content),native_approval=self.approval,
                observed=self.observed,now=NOW,lease_until=NOW+50,launch_until=NOW+45)
if __name__=="__main__":unittest.main()
