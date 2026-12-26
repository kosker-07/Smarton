"""Synthetic protected scope parser only, no actual approval/activation."""
from hashlib import sha256
import json,os,tempfile,unittest
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent,NATIVE_PURPOSE,SCOPE,PLAN
from internal.runtime.current115_metadata_review_scope import PURPOSE,PROPOSED,parse_native,parse_scope,native_from_fd,scope_from_fd
from test_current115_a01_metadata_review_intent import fixture,NOW
def h(raw):return sha256(raw).hexdigest()
def raw(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def canonical(v):return raw(v)[:-1]

class ScopeTests(unittest.TestCase):
    def setUp(self):
        v=fixture()
        self.native_raw=("\n".join((SCOPE,v["profile_cluster_identifier"],v["profile_journal_sha"],PLAN,"10.42.0.0/24",v["native_request_sha"],str(v["native_approval_until"]),NATIVE_PURPOSE))+"\n").encode("ascii")
        self.native=parse_native(self.native_raw,expected_sha=h(self.native_raw),expected_request_sha=v["native_request_sha"],now=NOW)
        self.scratch=dict(container_id="a"*64,image_id="sha256:"+"b"*64,volume_name="target-fixture",network_id="c"*64,private_ip="10.42.0.2",private_cidr="10.42.0.0/24",
            source_container_id="d"*64,source_image_id="sha256:"+"e"*64,source_volume_name="source-fixture",source_archive_sha="f"*64,source_stopped=True,approval_mount_sha=self.native.digest)
        v["native_approval_sha"]=self.native.digest;v["scratch_identity_commitment_sha"]=h(canonical(self.scratch))
        self.intent=prepare_review_intent(v,now=NOW)
        self.context={k:x for k,x in v.items() if k not in PROPOSED}
        self.doc=dict(purpose=PURPOSE,intent_text=self.intent.canonical_record.decode("ascii"),intent_sha=self.intent.commitment_sha256,
            identity_policy_sha="1"*64,nonce_sha="2"*64,root_operator_actor="root-approval-actor",operator_approval_until=NOW+35,
            scratch=self.scratch,scratch_sha=h(canonical(self.scratch)),reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False)
    def kwargs(self,**override):
        d=dict(native=self.native,observed_context=self.context,observed_scratch=self.scratch,expected_policy_sha="1"*64,
            expected_nonce_sha="2"*64,expected_root_actor="root-approval-actor",now=NOW);d.update(override);return d
    def invoke(self,doc=None,**kw):
        content=raw(self.doc if doc is None else doc)
        return parse_scope(content,expected_sha=h(content),**self.kwargs(**kw))
    def test_exact_scope_is_not_permission(self):
        candidate=self.invoke()
        self.assertEqual(candidate.state,"INDEPENDENT_SCOPE_REVIEW_REQUIRED")
        self.assertFalse(candidate.enrollment_authorized);self.assertFalse(candidate.transport_authorized)
    def test_wrong_scope_identity_expiry_or_extra(self):
        for k,v in (("purpose","wrong"),("intent_sha","3"*64),("identity_policy_sha","3"*64),("nonce_sha","3"*64),
                    ("root_operator_actor","owner-a"),("operator_approval_until",NOW+100),("reviewer_decision_only",False),
                    ("enrollment_authorized",True),("transport_authorized",True),("epoch",1)):
            with self.subTest(k=k),self.assertRaises(ValueError):self.invoke(dict(self.doc,**{k:v}))
        for k,v in (("container_id",self.scratch["source_container_id"]),("volume_name",self.scratch["source_volume_name"]),
                    ("source_stopped",False),("approval_mount_sha","4"*64),("private_ip","8.8.8.8")):
            changed=dict(self.scratch,**{k:v})
            with self.subTest(k=k),self.assertRaises(ValueError):self.invoke(dict(self.doc,scratch=changed),observed_scratch=changed)
        with self.assertRaises(ValueError):self.invoke(observed_context=dict(self.context,hold_commitment_sha="5"*64))
        with self.assertRaises(ValueError):self.invoke(expected_nonce_sha="6"*64)
    def test_previous_positive_purpose_and_duplicate_deny(self):
        native=self.native_raw.replace(NATIVE_PURPOSE.encode("ascii"),b"SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1")
        with self.assertRaises(ValueError):parse_native(native,expected_sha=h(native),expected_request_sha=self.context["native_request_sha"],now=NOW)
        content=raw(self.doc).replace(b'"reviewer_decision_only":true',b'"reviewer_decision_only":true,"reviewer_decision_only":true')
        with self.assertRaises(ValueError):parse_scope(content,expected_sha=h(content),**self.kwargs())
    def test_protected_fd_shape_only_synthetic(self):
        if os.geteuid()!=0:self.skipTest("root fixture FD required")
        with tempfile.TemporaryDirectory() as tmp:
            for name,content,parser,kw in (
                ("native",self.native_raw,native_from_fd,dict(expected_sha=h(self.native_raw),expected_request_sha=self.context["native_request_sha"],now=NOW)),
                ("review",raw(self.doc),scope_from_fd,dict(expected_sha=h(raw(self.doc)),**self.kwargs()))):
                path=os.path.join(tmp,name)
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400)
                try:os.write(fd,content)
                finally:os.close(fd)
                fd=os.open(path,os.O_RDONLY)
                try:self.assertIsNotNone(parser(fd,**kw))
                finally:os.close(fd)
                os.chmod(path,0o600)
                fd=os.open(path,os.O_RDONLY)
                try:
                    with self.assertRaises(ValueError):parser(fd,**kw)
                finally:os.close(fd)
if __name__=="__main__":unittest.main()
