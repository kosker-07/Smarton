import json, unittest
from dataclasses import replace
from uuid import UUID
from internal.skills.higgsfield_transport import *

RID="d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
SCOPE=MediaScope("tenant-one","subject-one","job-one","intent-one","account-one","A05")
BRIEF=Brief(MODEL_VIDEO,"Adult-facing abstract product animation",5,"9:16")
def body(state="queued",rid=RID,**extra):
    return json.dumps(dict(status=state,request_id=rid,status_url=f"{HOST}/requests/{rid}/status",cancel_url=f"{HOST}/requests/{rid}/cancel",**extra)).encode()
def complete(**extra):
    return body("completed",video={"url":"https://cdn.example.invalid/out.mp4?expires=soon"},expires_at="2030-01-01T00:00:00Z",**extra)

class Repo:
    """Test double only. The production repository is separately reviewed."""
    def __init__(self):
        self.records={}; self.stopped=False; self.allow=True; self.key_count=0
        self.reasons=[]; self.settlements=set(); self.settle_allowed=False
        self.conflicted=set(); self.calls=[]
    def key(self,s):return (s.tenant,s.subject,s.job,s.intent)
    def prepare(self,b):
        k=self.key(b.scope)
        if k in self.records:return self.records[k]
        if self.stopped or not self.allow:return None
        self.key_count+=1
        r=Record(b.scope,b.fingerprint,str(UUID(int=self.key_count)),None,"prepared",1)
        self.records[k]=r
        return r
    def load(self,s):
        r=self.records.get(self.key(s))
        return r if r is not None and r.scope==s else None
    def authorize_io(self,r,op):
        self.calls.append((op,r.revision))
        return self.allow and self.load(r.scope)==r and (op!="submit" or (not self.stopped and self.key(r.scope) not in self.conflicted))
    def record(self,r,o):
        assert self.load(r.scope)==r
        if r.request_id is not None:assert r.request_id==o.request_id
        n=replace(r,request_id=o.request_id,state=o.state,revision=r.revision+1)
        self.records[self.key(r.scope)]=n
        return n
    def record_reason(self,r,reason):
        self.reasons.append(reason)
        if reason=="provider_422":self.conflicted.add(self.key(r.scope))
    def settle_verified(self,r):
        if not self.settle_allowed:return False
        self.settlements.add(self.key(r.scope));return True
class TestAdapter(unittest.TestCase):
    def setUp(self):
        self.repo=Repo();self.calls=[];self.responses=[]
    def wire(self,scope,method,url,headers,data):
        r=self.repo.load(scope)
        assert r is not None # durable prepare before send, including replay
        if "Idempotency-Key" in headers:assert headers["Idempotency-Key"]==r.idempotency_key
        self.calls.append((scope,method,url,headers,data))
        x=self.responses.pop(0)
        if isinstance(x,Exception):raise x
        return x
    def adapter(self,**kw):
        config=dict(repository=self.repo,send=self.wire,allowed_models=frozenset({MODEL_IMAGE,MODEL_VIDEO}),
                    output_hosts=frozenset({"cdn.example.invalid"}),enabled=True)
        config.update(kw)
        return HiggsfieldAdapter(**config)
    def submit(self):
        self.responses.append(WireReply(200,body()))
        return self.adapter().submit(SCOPE,BRIEF)
    def test_disabled_no_repository_or_wire(self):
        self.assertEqual(self.adapter(enabled=False).submit(SCOPE,BRIEF).outcome,"NOT_SENT")
        self.assertEqual(self.repo.key_count,0)
    def test_model_and_typed_role_constraints(self):
        for b in (replace(BRIEF,model="unknown"),replace(BRIEF,duration=True),replace(BRIEF,duration=16),replace(BRIEF,aspect_ratio="2:1"),replace(BRIEF,prompt=" "*3),replace(BRIEF,model=MODEL_IMAGE)):
            self.assertEqual(self.adapter().submit(SCOPE,b).status_code,422)
        self.assertEqual(self.calls,[])
    def test_durable_key_before_submit_and_replay_original_id(self):
        first=self.submit();self.assertEqual(first.request_id,RID)
        replay=self.adapter().submit(SCOPE,BRIEF)
        self.assertEqual((replay.outcome,replay.request_id),("REPLAY",RID))
        self.assertEqual((len(self.calls),self.repo.key_count),(1,1))
        self.assertEqual(self.calls[0][2],HOST+"/"+MODEL_VIDEO)
        self.assertEqual(json.loads(self.calls[0][4])["sound"],"off")
    def test_body_endpoint_webhook_retention_mismatch(self):
        self.submit()
        for a,s,b in ((self.adapter(),SCOPE,replace(BRIEF,duration=6)),(self.adapter(webhook="https://hook.example.invalid/only"),SCOPE,BRIEF),
                      (self.adapter(retention_seconds=3600),SCOPE,BRIEF),(self.adapter(),replace(SCOPE,account_ref="other"),BRIEF),
                      (self.adapter(),replace(SCOPE,role="A04"),Brief(MODEL_IMAGE,"same concept"))):
            self.assertEqual(a.submit(s,b).status_code,422)
        self.assertEqual((len(self.calls),self.repo.key_count),(1,1))
    def test_ambiguous_restart_reuses_identical_request_bytes(self):
        self.responses.extend([TimeoutError(),WireReply(200,body())])
        a=self.adapter(webhook="https://hook.example.invalid/one",retention_seconds=3600)
        self.assertEqual(a.submit(SCOPE,BRIEF).outcome,"UNKNOWN_EXTERNAL")
        # New adapter instance, same persisted key/fingerprint.
        self.assertEqual(self.adapter(webhook="https://hook.example.invalid/one",retention_seconds=3600).submit(SCOPE,BRIEF).request_id,RID)
        self.assertEqual(self.calls[0],self.calls[1])
        self.assertIn("hf_webhook=",self.calls[0][2])
        self.assertEqual(self.calls[0][3]["Hf-Expires-After"],"3600")
        self.assertEqual(self.repo.key_count,1)
    def test_provider_422_never_regenerates_key(self):
        self.responses.append(WireReply(422,b"{}"))
        a=self.adapter()
        self.assertEqual(a.submit(SCOPE,BRIEF).status_code,422)
        self.assertEqual(a.submit(SCOPE,BRIEF).outcome,"NOT_SENT")
        self.assertEqual((len(self.calls),self.repo.key_count),(1,1))
    def test_bad_receipt_origin_or_duplicate_json(self):
        for raw in (body().replace(b"https://api.higgsfield.ai",b"https://evil.invalid"),b'{"status":"queued","status":"queued"}'):
            self.responses.append(WireReply(200,raw))
            self.assertEqual(self.adapter().submit(SCOPE,BRIEF).outcome,"UNKNOWN_EXTERNAL")
        self.assertEqual(self.repo.key_count,1)
    def test_stop_blocks_new_and_unknown_replay_not_existing_status(self):
        self.submit(); self.repo.stopped=True; self.repo.settle_allowed=True
        self.assertEqual(self.adapter().submit(replace(SCOPE,intent="two"),BRIEF).outcome,"NOT_SENT")
        self.responses.append(WireReply(200,complete()))
        r=self.adapter().poll(SCOPE)
        self.assertTrue(r.cost_settled);self.assertEqual(r.state,"completed")
        self.assertEqual(self.adapter().poll(SCOPE).state,"completed")
        self.assertEqual(len(self.repo.settlements),1)
    def test_stop_after_ambiguous_submit(self):
        self.responses.append(TimeoutError());self.adapter().submit(SCOPE,BRIEF)
        self.repo.stopped=True
        self.assertEqual(self.adapter().submit(SCOPE,BRIEF).outcome,"NOT_SENT")
        self.assertEqual(len(self.calls),1)
    def test_cancel_only_after_fresh_queued_and_reconcile(self):
        self.submit();self.repo.stopped=True;self.repo.settle_allowed=True
        self.responses.extend([WireReply(200,body()),WireReply(202,b""),WireReply(200,body("canceled"))])
        r=self.adapter().cancel(SCOPE)
        self.assertEqual((r.state,r.cost_settled),("canceled",True))
        self.assertEqual([x[1] for x in self.calls],["POST","GET","POST","GET"])
        self.assertEqual(self.calls[-2][2],f"{HOST}/requests/{RID}/cancel")
    def test_running_never_cancel_and_status_regression_denied(self):
        self.submit()
        self.responses.extend([WireReply(200,body("in_progress")),WireReply(200,body("queued"))])
        self.assertEqual(self.adapter().cancel(SCOPE).state,"in_progress")
        self.assertEqual(self.adapter().poll(SCOPE).outcome,"UNKNOWN_EXTERNAL")
        self.assertEqual([x[1] for x in self.calls],["POST","GET","GET"])
    def test_cancel_race_does_not_fake_refund(self):
        self.submit();self.responses.extend([WireReply(200,body()),WireReply(400,b"{}"),WireReply(200,body("in_progress"))])
        r=self.adapter().cancel(SCOPE)
        self.assertEqual((r.state,r.cost_settled),("in_progress",False))
    def test_invalid_output_still_independently_settles(self):
        self.submit();self.repo.settle_allowed=True
        self.responses.append(WireReply(200,body("completed",video={"url":"https://evil.invalid/a"},expires_at="2030-01-01T00:00:00Z")))
        r=self.adapter().poll(SCOPE)
        self.assertTrue(r.observation.output_error);self.assertEqual(r.observation.output_urls,())
        self.assertTrue(r.cost_settled)
    def test_poll_wrong_request_or_auth_failure(self):
        self.submit()
        self.responses.extend([WireReply(200,body("in_progress",rid="d7e6c0f3-6699-4f6c-bb45-2ad7fd915800")),WireReply(401,b"{}")])
        self.assertEqual(self.adapter().poll(SCOPE).outcome,"UNKNOWN_EXTERNAL")
        self.assertEqual(self.adapter().poll(SCOPE).outcome,"UNKNOWN_EXTERNAL")
        self.assertEqual(self.repo.load(SCOPE).state,"queued")
        self.assertEqual(self.adapter().poll(replace(SCOPE,tenant="other")).outcome,"NOT_SENT")
    def test_private_image_output_not_logged_and_no_claim_of_settlement(self):
        s=replace(SCOPE,role="A04")
        self.responses.extend([WireReply(200,body()),WireReply(200,body("completed",images=[{"url":"https://cdn.example.invalid/image.jpg"}],expires_at="2030-01-01T00:00:00Z"))])
        self.assertEqual(self.adapter().submit(s,Brief(MODEL_IMAGE,"abstract design")).request_id,RID)
        r=self.adapter().poll(s)
        self.assertEqual(r.observation.output_urls,("https://cdn.example.invalid/image.jpg",))
        self.assertFalse(r.cost_settled)
        self.assertNotIn("cdn.example",repr(r));self.assertNotIn("cdn.example",repr(r.observation))
if __name__=="__main__":unittest.main()
