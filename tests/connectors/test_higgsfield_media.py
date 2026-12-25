"""Synthetic fixture only: no network or real provider credentials."""
from dataclasses import dataclass, replace
from email.message import Message
import json
import unittest
from unittest.mock import patch
from internal.connectors import higgsfield_media as h

NOW = 1700000000
RID = "d7e6c0f3-6699-4f6c-bb45-2ad7fd9158ff"
H = "a"*64
CRED = "Key synthetic-id:synthetic-secret"
def raw(obj):
    return json.dumps(obj).encode()
def queued(**kw):
    return raw(dict(status="queued", request_id=RID,
        status_url=h.ORIGIN+"/requests/"+RID+"/status",
        cancel_url=h.ORIGIN+"/requests/"+RID+"/cancel", **kw))
@dataclass(frozen=True)
class Scope:
    tenant: str = "tenant-test"
    subject: str = "subject-test"
    environment: str = "development"
    generation: int = 1
class Credential:
    def authorization_header(self):
        return CRED
class Gateway:
    def __init__(self):
        self.scope=Scope()
        self.consumed=set()
        self.records=[]
        self.overrides={}
        self.calls=0
    def current(self, req, digest, operation, handle):
        self.calls+=1
        p=h.MediaPermit(operation,digest,self.scope,"grant-test",NOW+120,
            True,True,True,1000000,1000000,600000,500000,H,NOW+90,handle)
        return replace(p, **self.overrides)
    def consume_presend(self, req, digest, p):
        key=(digest,p.operation,p.handle_id)
        if p.operation=="submit" and key in self.consumed:
            return False
        self.consumed.add(key)
        return True
    def record(self, req, digest, p, result):
        self.records.append(result)
        return True
class Socket:
    def settimeout(self,n): pass
    def shutdown(self,n): pass
class Response:
    def __init__(self,status,body):
        self.status=status; self.body=body
        self.headers=Message()
        self.headers["Content-Type"]="application/json"
        self.headers["Content-Length"]=str(len(body))
        self.length=len(body); self.chunked=False; self.will_close=False
    def getheaders(self): return list(self.headers.items())
    def read(self,n): return self.body[:n]
    def close(self): pass
class Connection:
    def __init__(self, host, port, timeout, context):
        assert (host,port)==(h.HOST,443)
        assert context.check_hostname and context.verify_mode==h.ssl.CERT_REQUIRED
        self.sock=Socket()
    def connect(self): pass
    def request(self, method, path, body, headers):
        self.calls.append((method,path,body,dict(headers)))
    def getresponse(self): return self.reply
    def close(self): pass

class HiggsfieldTests(unittest.TestCase):
    def setUp(self):
        self.g=Gateway()
        self.req=h.MediaRequest("tenant-test","subject-test","job-test","A04",
          "Synthetic blank geometric scene","idem-test",(H,)*4,NOW+60)
        Connection.calls=[]
        Connection.reply=Response(200,queued())
        self.resolve=[]
        def load(scope):
            self.resolve.append(scope)
            return Credential()
        self.load=load
        self.adapter=h.HiggsfieldMediaAdapter(gateway=self.g,load_credential=load,
            quote_enabled=True,generation_enabled=True,status_enabled=True,cancel_enabled=True,clock=lambda: NOW)
        self.patches=[patch.object(h.http.client,"HTTPSConnection",Connection),
                      patch.object(h.ssl,"SSLSocket",Socket),
                      patch("socket.create_connection",side_effect=AssertionError("network forbidden"))]
        for p in self.patches: p.start(); self.addCleanup(p.stop)
    def execute(self,op="submit",handle=None):
        return self.adapter.execute(self.req,op,handle)
    def test_default_closed(self):
        a=h.HiggsfieldMediaAdapter(gateway=self.g,load_credential=self.load)
        for op in ("submit","estimate","status","cancel"):
            self.assertEqual(a.execute(self.req,op).state,"NOT_SENT")
        self.assertEqual(Connection.calls,[]); self.assertEqual(self.resolve,[])
    def test_ready_metadata_zero(self):
        self.g.overrides={"funded_microusd":0}
        self.assertEqual(self.adapter.readiness(self.req),h.MediaReadiness(True,False,False))
        self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(Connection.calls,[]); self.assertEqual(self.resolve,[])
    def test_configured_funded_disabled(self):
        a=h.HiggsfieldMediaAdapter(gateway=self.g,load_credential=self.load,clock=lambda: NOW)
        self.assertEqual(a.readiness(self.req),h.MediaReadiness(True,True,False))
        self.assertEqual(Connection.calls,[])
    def test_ready_independent_current(self):
        self.assertEqual(self.adapter.readiness(self.req),h.MediaReadiness(True,True,True))
        self.g.overrides={"policy_current":False}
        self.assertEqual(self.adapter.readiness(self.req),h.MediaReadiness(True,True,False))
        self.assertEqual(Connection.calls,[])
    def test_estimate_wire(self):
        Connection.reply=Response(200,raw({"usd":"0.012345"}))
        result=self.execute("estimate")
        self.assertEqual((result.state,result.quote_microusd),("QUOTED",12345))
        method,path,body,headers=Connection.calls[0]
        self.assertEqual((method,path),("POST","/estimate"+h.MODELS["A04"]))
        self.assertEqual(json.loads(body),{"prompt":self.req.prompt,"resolution":"1k","aspect_ratio":"16:9"})
        self.assertNotIn("Idempotency-Key",headers)
        self.assertEqual(headers["Authorization"],CRED)
    def test_quote_invalid(self):
        for v in (0.1,"0","1e-2","-1","NaN","0.0000001"):
            with self.subTest(v=v):
                Connection.reply=Response(200,raw({"usd":v}))
                self.assertEqual(self.execute("estimate").state,"UNKNOWN_EXTERNAL")
    def test_submit_wire_replay(self):
        result=self.execute()
        self.assertEqual((result.state,result.request_id),("QUEUED",RID))
        method,path,body,headers=Connection.calls[0]
        self.assertEqual((method,path),("POST",h.MODELS["A04"]))
        self.assertEqual(headers["Idempotency-Key"],self.req.idempotency_key)
        self.assertEqual(headers["Authorization"],CRED)
        self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(len(Connection.calls),1)
    def test_video_wire(self):
        self.req=replace(self.req,role="A05",evidence_sha256=(H,)*5)
        result=self.execute()
        self.assertEqual(result.state,"QUEUED")
        method,path,body,_=Connection.calls[0]
        self.assertEqual((method,path),("POST",h.MODELS["A05"]))
        self.assertEqual(json.loads(body),{"prompt":self.req.prompt,"resolution":"720p","aspect_ratio":"16:9","duration":5,"generate_audio":False})
    def test_status_output_not_fetched(self):
        Connection.reply=Response(200,raw({"status":"completed","request_id":RID,
           "images":[{"url":"https://example.invalid/private-signed-url"}]}))
        result=self.execute("status",RID)
        self.assertEqual((result.state,result.output_count),("COMPLETED",1))
        self.assertNotIn("private-signed-url",repr(result))
        self.assertEqual(Connection.calls[0][:2],("GET","/requests/"+RID+"/status"))
        self.assertEqual(len(Connection.calls),1)
    def test_cancel_wire(self):
        Connection.reply=Response(202,b"")
        self.assertEqual(self.execute("cancel",RID).state,"CANCEL_ACCEPTED")
        self.assertEqual(Connection.calls[0][:2],("POST","/requests/"+RID+"/cancel"))
    def test_rights_grant_budget(self):
        for overrides in ({"input_rights_verified":False},{"policy_current":False},
            {"configured":False},{"grant_expires_at":NOW},{"reserved_microusd":0},
            {"separate_media_budget_microusd":0},{"reserved_microusd":499999},
            {"funded_microusd":599999},{"quote_expires_at":NOW},{"quote_sha256":""},
            {"request_sha256":"b"*64},{"credential_scope":Scope(tenant="other")}):
            with self.subTest(overrides=overrides):
                self.g.overrides=overrides
                self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(Connection.calls,[]); self.assertEqual(self.resolve,[])
    def test_unapproved_roles_or_input(self):
        base=self.req
        for req in (replace(base,role="A15"),replace(base,evidence_sha256=(H,)),
                    replace(base,prompt="https://127.0.0.1/img"),
                    replace(base,deadline=NOW)):
            self.req=req
            self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(Connection.calls,[])
    def test_ssrf_handle(self):
        for handle in ("https://local.invalid","../evil","0/../../","%2f","//127.0.0.1"):
            self.assertEqual(self.execute("status",handle).state,"NOT_SENT")
        self.assertEqual(Connection.calls,[])
    def test_ssrf_provider_urls(self):
        for bad in ("http://api.higgsfield.ai/requests/"+RID+"/status",
                    "https://api.higgsfield.ai@evil.invalid/status",
                    "https://api.higgsfield.ai:443/requests/"+RID+"/status",
                    "https://127.0.0.1/status"):
            obj=json.loads(queued());obj["status_url"]=bad
            Connection.reply=Response(200,raw(obj))
            self.assertEqual(self.execute().state,"UNKNOWN_EXTERNAL")
            self.g.consumed.clear()
        self.assertEqual(len(Connection.calls),4)
    def test_redirect_no_follow(self):
        Connection.reply=Response(302,raw({"detail":"redirect"}))
        Connection.reply.headers["Location"]="https://evil.invalid/"
        self.assertEqual(self.execute().state,"UNKNOWN_EXTERNAL")
        self.assertEqual(len(Connection.calls),1)
    def test_credential_echo_no_result(self):
        Connection.reply=Response(200,queued(error=CRED))
        result=self.execute()
        self.assertEqual(result.state,"UNKNOWN_EXTERNAL")
        for r in self.g.records:
            self.assertNotIn(CRED,repr(r))
            self.assertIsNone(r.request_id)
    def test_post_tls_revoke(self):
        orig=self.g.current
        def current(*args):
            p=orig(*args)
            return replace(p,policy_current=False) if self.g.calls>1 else p
        self.g.current=current
        self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(Connection.calls,[])
    def test_timeout_ambiguous_never_resubmit(self):
        def timeout(c):
            raise TimeoutError("fixture")
        with patch.object(Connection,"getresponse",timeout):
            self.assertEqual(self.execute().state,"UNKNOWN_EXTERNAL")
        self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(len(Connection.calls),1)
    def test_secret_resolver_error(self):
        def bad(scope): raise ValueError(CRED)
        a=h.HiggsfieldMediaAdapter(gateway=self.g,load_credential=bad,
          generation_enabled=True,clock=lambda:NOW)
        result=a.execute(self.req,"submit")
        self.assertEqual(result.state,"NOT_SENT")
        self.assertNotIn(CRED,repr(result))
        self.assertEqual(Connection.calls,[])
    def test_exact_request_digest(self):
        orig=h.request_digest(self.req)
        for req in (replace(self.req,prompt="different"),
                    replace(self.req,job_id="other"),
                    replace(self.req,evidence_sha256=("b"*64,)*4),
                    replace(self.req,idempotency_key="different")):
            self.assertNotEqual(h.request_digest(req),orig)
    def test_status_wrong_id(self):
        Connection.reply=Response(200,raw({"status":"completed",
          "request_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
          "images":[{"url":"https://example.invalid/a"}]}))
        self.assertEqual(self.execute("status",RID).state,"UNKNOWN_EXTERNAL")
    def test_bad_framing(self):
        Connection.reply.headers["Content-Length"]="100"
        self.assertEqual(self.execute().state,"UNKNOWN_EXTERNAL")
    def test_unknown_commit(self):
        self.g.record=lambda *a: False
        self.assertEqual(self.execute().state,"UNKNOWN_EXTERNAL")
        self.assertEqual(self.execute().state,"NOT_SENT")
        self.assertEqual(len(Connection.calls),1)
if __name__=="__main__":
    unittest.main(verbosity=2)
