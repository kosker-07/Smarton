"""Actual disposable PG16 + pinned loopback TLS for the eight-role review route.

Fixture database is NOT the canonical production broker. It verifies the common
adapter against real durable once-only state, current synthetic evidence, all
eight exact reviewed role contracts/output schemas, and real local TLS. No
provider requests, customer data, actual credentials, or spent dollars.
"""
import importlib
import json
import os
from pathlib import Path
import ssl
import socket
from unittest.mock import patch
import subprocess
import tempfile
from dataclasses import replace
from hashlib import sha256
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from threading import Thread
from concurrent.futures import ThreadPoolExecutor
import time

import psycopg
from test_contracts import fixture_policy, raw, pin
from test_role_execution import reviewed_bytes
from internal.runtime.openai_specialist_shared_review import (
    ROLE_IDS, POLICY_VERSION, MODEL, prepare_specialist_review,
    OpenAISpecialistSharedReview, SpecialistReviewGateway,
)
from internal.runtime.provider_openai_loopback_review_wire import (
    OpenAILoopbackReviewWire, redacted_correlation,
)
from internal.runtime.provider_transport_broker_proposal import BrokerLaunch
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.model_output import Usage
from internal.skills.openai_transport import DispatchPermit, _payload
from internal.skills.role_execution import Authority, ApprovedEvidence, ExecutionKey, REVIEWED_MANIFEST

MODULES={
    "A03":"test_social_copy_draft","A06":"test_social_copy_draft",
    "A07":"test_seo_aso_draft","A08":"test_seo_aso_draft",
    "A09":"test_role_artifact_geo_affiliate","A10":"test_role_artifact_geo_affiliate",
    "A11":"test_paid_partnership_draft","A12":"test_paid_partnership_draft",
}
FIXTURE_KEY="smarton_fixture_synthetic_not_a_provider_key"
CHECKS=set()

def check(label, value):
    if label in CHECKS or not value:
        raise AssertionError(label)
    CHECKS.add(label)
    print("PASS "+label,flush=True)

def conn():
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_SPEC_SHARED_DISPOSABLE")=="yes"
    assert os.getenv("PGHOST")=="127.0.0.1" and os.getenv("PGUSER")=="smarton_ci"
    assert os.getenv("PGDATABASE")=="smarton_ci" and os.getenv("PGPASSWORD")=="smarton_disposable_test_only"
    return psycopg.connect()

def setup():
    with conn() as d:
        check("actual_pg16",d.execute("SHOW server_version_num").fetchone()[0][:2]=="16")
        d.execute("CREATE TABLE specialist_review_fixture(launch text PRIMARY KEY, request_sha text NOT NULL UNIQUE, shape_sha text NOT NULL, active boolean NOT NULL DEFAULT true, state text NOT NULL DEFAULT 'READY', response_sha text, normalized_sha text)")
        d.execute("CREATE TABLE specialist_review_audit(launch text NOT NULL, stage text NOT NULL, state text NOT NULL)")

class Gateway(SpecialistReviewGateway):
    def __init__(self, auth, manifest, content, *, plan=None, launch=None, seed=True):
        self.auth=auth;self.manifest=manifest;self.content=content
        self.bad_evidence=False
        self.plan=plan or prepare_specialist_review(authority=auth,manifest=manifest,
            content=content,evidence=self.evidence,audit=lambda _:True)
        req=self.plan.request
        self.launch=launch or BrokerLaunch(auth.key,pin(("launch:"+auth.key.job_id).encode()),1,
            pin(b"fixture-owner"),auth.scope_grant_id,req.request_sha256,self.plan.payload_sha256,
            self.plan.shape_sha256,"openai",MODEL,"ref-fixture-specialist",1,pin(b"fixture_config"),
            req.deadline)
        self.permit=DispatchPermit(req.request_sha256,self.plan.payload_sha256,MODEL,
            self.launch.credential_ref,self.launch.configuration_sha256,self.launch.expires_at,
            auth.max_input_tokens,1000000,1000000,auth.reserved_microusd)
        self.resolve_count=0
        self.revoke_tls=False
        self.bad_credential=False
        self.bad_evidence=False
        if seed:
            with conn() as d:
                d.execute("INSERT INTO specialist_review_fixture(launch,request_sha,shape_sha) VALUES(%s,%s,%s)",
                    (self.launch.launch_sha256,req.request_sha256,self.plan.shape_sha256))

    def _state(self):
        with conn() as d:
            return d.execute("SELECT active,state,response_sha,normalized_sha FROM specialist_review_fixture WHERE launch=%s",
                         (self.launch.launch_sha256,)).fetchone()

    def authenticated_launch(self):
        return self.launch

    def current(self,key):
        row=self._state()
        return self.auth if key==self.auth.key and row is not None and row[0] else None

    def evidence(self,key,artifact_id):
        if key!=self.auth.key:return None
        ref=next((x for x in self.auth.role_job.inputs if x.id==artifact_id),None)
        if ref is None:return None
        return ApprovedEvidence(key.tenant,ref.id,ref.digest,ref.kind.encode(),
            not self.bad_evidence,"openai",self.auth.scope_grant_id)

    def audit(self,event):
        with conn() as d:
            d.execute("INSERT INTO specialist_review_audit VALUES(%s,%s,%s)",
                (self.launch.launch_sha256,event.stage,event.state))
        return True

    def consume_exact(self,launch,plan):
        if launch!=self.launch or plan.authority!=self.auth:return None
        with conn() as d:
            row=d.execute("""UPDATE specialist_review_fixture SET state='CONSUMED'
                WHERE launch=%s AND request_sha=%s AND shape_sha=%s AND active AND state='READY'
                RETURNING launch""",(launch.launch_sha256,plan.request.request_sha256,plan.shape_sha256)).fetchone()
        return self.permit if row else None

    def count_exact(self,launch,permit,body):
        # Deterministic fixture byte count, NOT actual model tokenizer evidence.
        assert launch==self.launch and permit==self.permit and pin(body)==permit.payload_sha256
        return len(body)

    def resolve_synthetic_credential(self,launch,permit):
        assert launch==self.launch and permit==self.permit and self._state()[:2]==(True,"CONSUMED")
        self.resolve_count+=1
        return "invalid_non_fixture_namespace" if self.bad_credential else FIXTURE_KEY

    def consume_presend_after_tls(self,launch,plan,permit):
        assert launch==self.launch and permit==self.permit and plan.authority==self.auth
        with conn() as d:
            if self.revoke_tls:
                # Committed before this transaction exits, with no admitted
                # PRESEND. Actual TLS exists but HTTP bytes are not authorized.
                d.execute("UPDATE specialist_review_fixture SET active=false WHERE launch=%s",
                          (launch.launch_sha256,))
            row=d.execute("""UPDATE specialist_review_fixture SET state='PRESEND'
                WHERE launch=%s AND request_sha=%s AND shape_sha=%s AND active AND state='CONSUMED'
                RETURNING launch""",(launch.launch_sha256,plan.request.request_sha256,plan.shape_sha256)).fetchone()
        return permit if row else None

    def verify_usage(self,launch,ev):
        if (launch!=self.launch or self._state()[:2]!=(True,"PRESEND") or
            ev.request_sha256!=self.permit.request_sha256 or ev.payload_sha256!=self.permit.payload_sha256):
            return None
        # Synthetic measured fixture usage. Never settles any real money.
        return Usage(ev.input_tokens,ev.output_tokens,ev.input_tokens+ev.output_tokens)

    def record_terminal(self,launch,outcome,response_sha,normalized_sha):
        assert launch==self.launch and outcome in ("REVIEW_PENDING","BLOCKED","NOT_SENT","UNKNOWN_EXTERNAL")
        with conn() as d:
            row=d.execute("""UPDATE specialist_review_fixture SET state=%s,response_sha=%s,normalized_sha=%s
                WHERE launch=%s AND state IN ('CONSUMED','PRESEND')
                  AND (%s::text IS NULL OR active)
                RETURNING launch""",
                (outcome,response_sha,normalized_sha,launch.launch_sha256,normalized_sha)).fetchone()
        return row is not None

def fixture(role, serial, manifest, content):
    loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True)
    entry=next(e for e in json.loads(manifest)["skills"] if e["roles"]==[role])
    contract=loader.load(role,entry["skill"],entry["version"],entry["digest"])
    policy=fixture_policy(contract)
    key=ExecutionKey(policy.job.tenant,"fixture-subject","specialist-"+role+"-"+str(serial),policy.job.actor_id,1)
    end=int(time.time())+300
    a=Authority(key,role,contract.skill,contract.version,contract.digest,contract.envelope.digest,
        REVIEWED_MANIFEST,policy.job,POLICY_VERSION,"fixture-grant-"+str(serial),1,"fixture-reserve-"+str(serial),
        1,"operating","USD",100000,MODEL,"gpt-primary","openai","fixture-idem-"+str(serial),
        end,end,end,end,30000,512,"AUTHORIZED_PILOT",True,True,True,True,1,
        "model_inference","model_inference")
    return Gateway(a,manifest,content)

class TLSFixture:
    def __init__(self, g, *, invalid=False, fixture_key=FIXTURE_KEY, response_id='resp_synthetic_specialist'):
        self.g=g;self.invalid=invalid;self.calls=[]
        self.tmp=tempfile.TemporaryDirectory()
        p=Path(self.tmp.name)
        self.cert=p/"cert.pem";key=p/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1",
            "-keyout",str(key),"-out",str(self.cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        expected=_payload(g.plan.request)
        reply=importlib.import_module(MODULES[g.auth.role]).fixture_reply(g.plan.policy)
        if type(reply) is not bytes:reply=raw(reply)
        reply_text=reply.decode()
        if invalid:reply_text='{"execution_authorized":true}'
        response=raw({"status":"completed","model":MODEL,"id":response_id,
            "output":[{"type":"message","role":"assistant","status":"completed",
                        "content":[{"type":"output_text","text":reply_text}]}],
            "usage":{"input_tokens":10,"output_tokens":5}})
        enclosing=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                body=self.rfile.read(int(self.headers["Content-Length"]))
                good=(self.path=="/v1/responses" and body==expected and
                      self.headers["Authorization"]=="Bearer "+fixture_key and
                      self.headers["X-Client-Request-Id"]==redacted_correlation(g.plan.request.request_sha256))
                enclosing.calls.append(good)
                if not good:self.send_error(400);return
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(response)))
                self.end_headers();self.wfile.write(response)
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.server.daemon_threads=True
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(str(self.cert),str(key))
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.thread=Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        der=ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        self.wire=OpenAILoopbackReviewWire(self.server.server_port,self.cert.read_bytes(),sha256(der).hexdigest(),
            redacted_correlation(g.plan.request.request_sha256))

    def __enter__(self):return self
    def __exit__(self,*args):
        self.server.shutdown();self.server.server_close();self.thread.join(5);self.tmp.cleanup()

    def execute(self,*,enabled=True):
        return OpenAISpecialistSharedReview(self.g,self.wire,enabled).execute(
            manifest=self.g.manifest,content=self.g.content)

def main():
    setup()
    manifest,content=reviewed_bytes()
    check("exact_eight_roles",ROLE_IDS==frozenset(MODULES))
    for i,role in enumerate(sorted(ROLE_IDS),1):
        g=fixture(role,i,manifest,content)
        with TLSFixture(g) as wire:
            result=wire.execute(enabled=False)
            check(role+"_default_off",result.state=="NOT_SENT" and wire.calls==[] and g._state()[1]=="READY")
            result=wire.execute()
            # DRAFT not independent acceptance or production execution.
            check(role+"_actual_tls_one",wire.calls==[True] and g.resolve_count==1)
            check(role+"_normalized_draft",result.state=="REVIEW_PENDING" and not result.execution_authorized
                  and not result.production and type(result.normalized) is bytes
                  and pin(result.normalized)==result.normalized_sha256)
            v=json.loads(result.normalized)
            check(role+"_exact_role_and_closed",v["role"]==role and v["execution_authorized"] is False)
            check(role+"_durable_terminal",g._state()==(True,"REVIEW_PENDING",result.response_sha256,result.normalized_sha256))
            # New broker-bound gateway, same persisted exact launch, no reseed.
            restart=Gateway(g.auth,manifest,content,plan=g.plan,launch=g.launch,seed=False)
            again=OpenAISpecialistSharedReview(restart,wire.wire,True).execute(manifest=manifest,content=content)
            check(role+"_restart_no_retry",again.state=="NOT_SENT" and wire.calls==[True] and restart.resolve_count==0)
    g=fixture("A07",20,manifest,content)
    with TLSFixture(g) as w:
        g.revoke_tls=True
        r=w.execute()
        check("after_tls_revoked_no_http",r.state=="NOT_SENT" and w.calls==[] and g._state()[0] is False)
        check("revoked_restart_denied",w.execute().state=="NOT_SENT" and w.calls==[])
    g=fixture("A09",21,manifest,content)
    with TLSFixture(g) as w:
        g.bad_credential=True
        check("nonfixture_credential_denied",w.execute().state=="NOT_SENT" and w.calls==[] and g.resolve_count==1)
    g=fixture("A08",22,manifest,content)
    with TLSFixture(g) as w:
        g.bad_evidence=True
        check("bad_evidence_no_admission",w.execute().state=="NOT_SENT" and w.calls==[] and g._state()[1]=="READY")
    g=fixture("A06",23,manifest,content)
    with TLSFixture(g) as w:
        g.auth=replace(g.auth,reservation_active=False)
        check("reservation_revoked_no_admission",w.execute().state=="NOT_SENT" and w.calls==[] and g._state()[1]=="READY")
    g=fixture("A11",24,manifest,content)
    with TLSFixture(g,invalid=True) as w:
        check("invalid_output_ambiguous",w.execute().state=="UNKNOWN_EXTERNAL" and w.calls==[True]
              and g._state()[1]=="UNKNOWN_EXTERNAL")
        check("invalid_output_no_retry",w.execute().state=="NOT_SENT" and w.calls==[True])
    g=fixture("A10",26,manifest,content)
    with TLSFixture(g) as w:
        g.launch=replace(g.launch,request_sha256="0"*64)
        check("forged_launch_request_denied",w.execute().state=="NOT_SENT" and w.calls==[]
              and g._state()[1]=="READY" and g.resolve_count==0)
    g=fixture("A03",27,manifest,content)
    with TLSFixture(g) as w:
        g.auth=replace(g.auth,role="A01")
        check("first_four_not_routed_here",w.execute().state=="NOT_SENT" and w.calls==[]
              and g._state()[1]=="READY")
    g=fixture("A12",25,manifest,content)
    with TLSFixture(g) as w:
        with ThreadPoolExecutor(max_workers=2) as ex:
            results=list(ex.map(lambda _:w.execute(),range(2)))
        check("concurrent_single_send",sorted(r.state for r in results)==["NOT_SENT","REVIEW_PENDING"]
              and w.calls==[True] and g.resolve_count==1)
    print("SPECIALIST_SHARED_RESULT "+str(len(CHECKS))+" unique checks PASS; roles=8 actual_loopback_tls=8+2 paid=0 external=0 production=false canonical_gateway=false",flush=True)
if __name__=="__main__":
    # No Python network address other than literal local IPv4 in this fixture.
    real=socket.getaddrinfo
    def local_only(host,*args,**kwargs):
        if host!="127.0.0.1":raise AssertionError("non-loopback network forbidden")
        return real(host,*args,**kwargs)
    with patch("socket.getaddrinfo",side_effect=local_only):
        main()
