import json, unittest, time, threading
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
from internal.skills.higgsfield_bounded_transport import BoundedMediaTransport
from dataclasses import replace
from uuid import UUID
from internal.skills.higgsfield_transport import *

RID="d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
SCOPE=MediaScope("tenant-one","subject-one","job-one","intent-one","account-one","A05")
BRIEF=Brief(MODEL_VIDEO,"Adult-facing abstract product animation",5,"9:16")
def body(state="queued",rid=RID,**extra):
    return json.dumps(dict(status=state,request_id=rid,status_url=f"{HOST}/requests/{rid}/status",cancel_url=f"{HOST}/requests/{rid}/cancel",**extra)).encode()
def future():return (datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat()
def complete(**extra):
    return body("completed",video={"url":"https://cdn.example.invalid/out.mp4?expires=soon"},expires_at=future(),**extra)

class Repo:
    """Test double only. The production repository is separately reviewed."""
    def __init__(self):
        self.records={}; self.stopped=False; self.allow=True; self.key_count=0
        self.reasons=[]; self.settlements=set(); self.settle_allowed=False
        self.conflicted=set(); self.calls=[];self.permits={};self.presends=set();self.last_observation=None;self.retention={}
    def key(self,s):return (s.tenant,s.subject,s.job,s.intent)
    def prepare(self,b):
        k=self.key(b.scope)
        if k in self.records:return self.records[k]
        if self.stopped or not self.allow:return None
        self.key_count+=1
        r=Record(b.scope,b.fingerprint,str(UUID(int=self.key_count)),None,"prepared",1)
        self.records[k]=r;self.retention[k]=b.retention
        return r
    def load(self,s):
        r=self.records.get(self.key(s))
        return r if r is not None and r.scope==s else None
    def authorize_io(self,r,op):
        self.calls.append((op,r.revision))
        good=self.allow and self.load(r.scope)==r and (op!="submit" or (not self.stopped and self.key(r.scope) not in self.conflicted))
        if good:self.permits[(r.idempotency_key,r.revision)]=DispatchPermit(r,op,int(time.time()*1000)+30000,self.retention[self.key(r.scope)],int(time.time()*1000)+60000)
        return good
    def dispatch_permit(self,r,operation):
        p=self.permits.get((r.idempotency_key,r.revision))
        return p if p and p.operation==operation else None
    def presend(self,permit):
        k=(permit.record.idempotency_key,permit.record.revision)
        if k in self.presends or self.permits.get(k)!=permit or not self.allow or (permit.operation=="submit" and self.stopped):return False
        self.presends.add(k);return True
    def clear(self,r):
        k=(r.idempotency_key,r.revision);self.permits.pop(k,None);self.presends.discard(k)
    def record(self,r,o):
        assert self.load(r.scope)==r
        if r.request_id is not None:assert r.request_id==o.request_id
        self.last_observation=o;self.clear(r)
        n=replace(r,request_id=o.request_id,state=o.state,revision=r.revision+1,output_error=o.output_error)
        self.records[self.key(r.scope)]=n
        return n
    def record_reason(self,r,reason):
        self.reasons.append(reason);self.clear(r)
        if reason=="provider_422":self.conflicted.add(self.key(r.scope))
    def settle_verified(self,r):
        if not self.settle_allowed:return False
        self.settlements.add(self.key(r.scope));return True
class Frame:
    def __init__(self,reply,headers=None):
        self.status=reply.status;self.data=reply.body;self.length=len(reply.body)
        self.headers=SimpleNamespace(defects=[]);self.chunked=False;self.will_close=False
        self.hh=headers if headers is not None else [("Content-Type","application/json"),("Content-Length",str(len(reply.body)))]
    def getheaders(self):return self.hh
    def read(self,n):
        chunk=self.data[:n];self.data=self.data[n:];return chunk
    def close(self):pass

class TestAdapter(unittest.TestCase):
    def setUp(self):
        self.repo=Repo();self.calls=[];self.responses=[]
    def wire(self,scope,method,url,headers,data,deadline,limit,before_send):
        before_send()
        assert scope==next(p.record.scope for p in self.repo.permits.values() if (p.record.idempotency_key,p.record.revision) in self.repo.presends)
        r=self.repo.load(scope)
        assert r is not None # durable prepare before send, including replay
        if "Idempotency-Key" in headers:assert headers["Idempotency-Key"]==r.idempotency_key
        self.calls.append((scope,method,url,headers,data))
        x=self.responses.pop(0)
        if isinstance(x,Exception):raise x
        return Frame(x)
    def adapter(self,**kw):
        config=dict(repository=self.repo,send=BoundedMediaTransport(exchange=self.wire),retention_seconds=3600,allowed_models=frozenset({MODEL_IMAGE,MODEL_VIDEO}),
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
                      (self.adapter(retention_seconds=7200),SCOPE,BRIEF),(self.adapter(),replace(SCOPE,account_ref="other"),BRIEF),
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
        self.responses.append(WireReply(200,body("completed",video={"url":"https://evil.invalid/a"},expires_at=future())))
        r=self.adapter().poll(SCOPE)
        self.assertTrue(r.observation.output_error);self.assertEqual(r.observation.output_count,0)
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
        self.responses.extend([WireReply(200,body()),WireReply(200,body("completed",images=[{"url":"https://cdn.example.invalid/image.jpg"}],expires_at=future()))])
        self.assertEqual(self.adapter().submit(s,Brief(MODEL_IMAGE,"abstract design")).request_id,RID)
        r=self.adapter().poll(s)
        self.assertEqual(r.observation.output_count,1)
        self.assertFalse(r.cost_settled)
        self.assertEqual(self.repo.last_observation.output_urls,("https://cdn.example.invalid/image.jpg",))
        self.assertFalse(hasattr(r.observation,"output_urls"))
        self.assertNotIn("cdn.example",repr(r));self.assertNotIn("cdn.example",repr(r.observation))
class TestBoundedWire(unittest.TestCase):
    def binding_permit(self):
        from internal.skills.higgsfield_transport import _make_binding
        b=_make_binding(SCOPE,BRIEF,frozenset({MODEL_VIDEO}),None,3600)
        r=Record(SCOPE,b.fingerprint,RID,None,"prepared",1)
        now=int(time.time()*1000)
        return b,DispatchPermit(r,"submit",now+30000,3600,now+60000)
    def invoke(self,exchange,*,permit=None,headers=None,url=None,body=None,presend=lambda p:True):
        b,p=self.binding_permit(); p=permit or p
        h={"Content-Type":"application/json","Idempotency-Key":p.record.idempotency_key,"Hf-Expires-After":"3600"}
        return BoundedMediaTransport(exchange=exchange)(SCOPE,"POST",url or HOST+b.endpoint,headers or h,body or b.body,p,presend)
    def test_expired_permit_or_local_replay_window_never_exchange(self):
        b,p=self.binding_permit();calls=[]
        for bad in (replace(p,expiry_ms=0),replace(p,replay_until_ms=0)):
            with self.assertRaises(TimeoutError):self.invoke(lambda *args:calls.append(args),permit=bad)
        self.assertEqual(calls,[])
    def test_fixed_endpoint_and_fingerprint_denied_before_exchange(self):
        calls=[]
        for kw in (dict(url="https://evil.invalid/"),dict(url=HOST+"/arbitrary"),dict(body=b'{"prompt":"changed"}'),dict(headers={"Authorization":"bad"})):
            with self.assertRaises(ValueError):self.invoke(lambda *args:calls.append(args),**kw)
        self.assertEqual(calls,[])
    def test_presend_denied_or_skipped_no_accepted_reply(self):
        writes=[]
        def exchange(*args):
            args[-1]();writes.append(True);return Frame(WireReply(200,body()))
        with self.assertRaises(TimeoutError):self.invoke(exchange,presend=lambda p:False)
        self.assertEqual(writes,[])
        with self.assertRaises(TimeoutError):self.invoke(lambda *args:Frame(WireReply(200,body())))
    def test_response_conflicting_framing_redirect_and_short_body_denied(self):
        for status,headers in ((200,[("Content-Type","application/json"),("Content-Length","1"),("Content-Length","1")]),
                   (200,[("Content-Type","application/json"),("Content-Length","1")]),(302,[("Content-Type","application/json")] )):
            def exchange(*args):
                args[-1]();return Frame(WireReply(status,body()),headers)
            with self.assertRaises(TimeoutError):self.invoke(exchange)
    def test_timeout_late_before_send_denied(self):
        b,p=self.binding_permit();p=replace(p,expiry_ms=int(time.time()*1000)+50)
        writes=[]
        def exchange(*args):
            time.sleep(.08);args[-1]();writes.append(True);return Frame(WireReply(200,body()))
        with self.assertRaises(TimeoutError):self.invoke(exchange,permit=p)
        time.sleep(.1)
        self.assertEqual(writes,[])
    def test_cancel_ack_requires_strict_header_syntax(self):
        s=SCOPE; r=Record(s,"a"*64,str(UUID(int=1)),RID,"queued",2)
        now=int(time.time()*1000); p=DispatchPermit(r,"cancel",now+30000,3600,now+60000)
        for malformed in (("X-Unsafe\n", "ignored"), ("X-Unsafe", "bad\r\nvalue")):
            def exchange(*args):
                args[-1](); return Frame(WireReply(202,b""),[("Content-Length","0"),malformed])
            with self.assertRaises(TimeoutError):
                BoundedMediaTransport(exchange=exchange)(s,"POST",f"{HOST}/requests/{RID}/cancel",{},None,p,lambda _:True)
    def test_lingering_callback_prevents_second_exchange_and_late_send(self):
        b,p=self.binding_permit(); p=replace(p,expiry_ms=int(time.time()*1000)+100)
        entered=threading.Event(); release=threading.Event(); exited=threading.Event(); calls=[]; writes=[]
        def exchange(scope,*args):
            calls.append(scope); entered.set()
            try:
                if len(calls)==1:release.wait(3)
                args[-1](); writes.append(True)
                return Frame(WireReply(200,body()))
            finally:exited.set()
        transport=BoundedMediaTransport(exchange=exchange)
        h={"Content-Type":"application/json","Idempotency-Key":p.record.idempotency_key,"Hf-Expires-After":"3600"}
        try:
            with self.assertRaises(TimeoutError):transport(SCOPE,"POST",HOST+b.endpoint,h,b.body,p,lambda _:True)
            self.assertTrue(entered.is_set())
            fresh=replace(p,expiry_ms=int(time.time()*1000)+30000)
            with self.assertRaisesRegex(TimeoutError,"transport_busy"):
                transport(SCOPE,"POST",HOST+b.endpoint,h,b.body,fresh,lambda _:True)
            self.assertEqual(calls,[SCOPE]);self.assertEqual(writes,[])
        finally:
            release.set();self.assertTrue(exited.wait(2))
        self.assertEqual(writes,[])
        # Synchronize on the internal lock to prove the abandoned callback
        # really exited before allowing a subsequent fresh authorized request.
        self.assertTrue(transport._active.acquire(timeout=2));transport._active.release()
        self.assertEqual(transport(SCOPE,"POST",HOST+b.endpoint,h,b.body,fresh,lambda _:True).status,200)
        self.assertEqual(calls,[SCOPE,SCOPE]);self.assertEqual(writes,[True])
    def test_exchange_receives_exact_authorized_scope(self):
        seen=[]
        def exchange(scope,*args):
            seen.append(scope); args[-1](); return Frame(WireReply(200,body()))
        self.assertEqual(self.invoke(exchange).status,200)
        self.assertEqual(seen,[SCOPE])
    def test_expired_and_excessive_future_locator_quarantines_cost(self):
        for expiry in ((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),
                       (datetime.now(timezone.utc)+timedelta(days=1)).isoformat()):
            t=TestAdapter();t.setUp();t.submit();t.repo.settle_allowed=True
            t.responses.append(WireReply(200,body("completed",video={"url":"https://cdn.example.invalid/test"},expires_at=expiry)))
            r=t.adapter().poll(SCOPE)
            self.assertTrue(r.observation.output_error);self.assertTrue(r.cost_settled);self.assertEqual(r.observation.output_count,0)
            self.assertEqual(t.repo.last_observation.output_urls,())
if __name__=="__main__":unittest.main()
