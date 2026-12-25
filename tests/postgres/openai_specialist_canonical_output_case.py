"""Actual canonical specialist broker-local TLS review fixture, all eight.

Uses the exact existing canonical current/queue/attempt/HELD/vault fixture.
Upstream accepted GM and A06 fact-checked copy remain explicitly synthetic
fixture history. Every specialist's own response is one actual pinned local
TLS request and committed canonical dispatch + observation, not a provider
request or independent final artifact acceptance.
"""
from hashlib import sha256
from pathlib import Path
import os,socket
from unittest.mock import patch
from psycopg import sql
import customer_strategy_specialist_dag_case as dag
import openai_specialist_canonical_current_case as setup
from openai_specialist_shared_review_case import TLSFixture
from internal.runtime.openai_specialist_shared_review import OpenAISpecialistSharedReview,MODEL
from internal.runtime.openai_specialist_canonical_gateway import SpecialistCanonicalReviewGateway
from internal.runtime.provider_transport_broker_proposal import BrokerLaunch
from internal.skills.role_attempts import AttemptUnavailable
from internal.vault.customer_keys import VaultCipher
from openai_specialist_output_positive_case import prepare_output_fixture,enroll_output_fixture,run_observed_output_fixture
from internal.runtime.specialist_output_promotion import ObservedSpecialistResponse,reconstruct_specialist_output
ROOT=Path(__file__).resolve().parents[2]
CHECKS=set()
KEY="sk-smarton_fixture_only_not_a_provider_key"
def check(label,ok):
    if label in CHECKS or not ok:raise AssertionError(label)
    CHECKS.add(label);print("PASS "+label,flush=True)
def main(*,selected_roles=None,after_accepted=None,before_roles=None,same_run_copy=None):
    assert os.getenv("SMARTON_SPECIALIST_BROKER_DISPOSABLE")=="yes"
    pins={}
    def install(f):
        pins.update(prepare_output_fixture(f))
        with f["admin"]() as c:
            c.execute("CREATE ROLE customer_strategy_specialist_broker LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL")
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO customer_strategy_specialist_broker").format(sql.Identifier(dag.DB)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO production_usage_reviewer").format(sql.Identifier(dag.DB)))
            for k in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                c.execute(sql.SQL("ALTER ROLE customer_strategy_specialist_broker SET {}=0").format(sql.Identifier(k)))
            c.commit()
            c.execute((ROOT/"internal/db/openai_specialist_canonical_broker_v1.proposal.sql").read_text(),prepare=False);c.commit()
            check("broker_default_empty_canonical",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.specialist_broker_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone()==(0,0))
            check("broker_preserves_original_transport_catalog",c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()==(True,))
            check("broker_private_metadata_no_raw_acl",c.execute("""SELECT NOT has_table_privilege('customer_strategy_specialist_broker','snapshot_v1.specialist_broker_binding','SELECT'),
              NOT has_table_privilege('customer_strategy_specialist_broker','snapshot_v1.customer_api_vault','SELECT'),
              NOT has_function_privilege('customer_strategy_specialist_broker','snapshot_v1.specialist_broker_consume_and_cipher(text,text,text,text,bigint,bytea)','EXECUTE')""").fetchone()==(True,True,True))
        if before_roles is not None:before_roles(f)
    def per_role(role,ctx):
        a=ctx["authority"];p=ctx["plan"];c=ctx["candidate"];k=a.key;f=ctx["dag"];conn=ctx["connect"]
        enroll_output_fixture(f,a)
        with conn("snapshot_owner") as d:
            d.execute("SELECT snapshot_v1.specialist_broker_scope(%s,%s,%s)",(k.tenant,k.subject,k.job_id))
            d.execute("INSERT INTO snapshot_v1.specialist_broker_binding VALUES(%s,%s,%s,%s,'customer_strategy_specialist_broker',%s,to_timestamp(%s))",
                       (k.tenant,k.subject,k.job_id,k.lease_generation,c.launch_sha256,c.expires_at))
        launch=BrokerLaunch(k,c.launch_sha256,c.epoch,c.owner_decision_sha256,a.scope_grant_id,
            p.request.request_sha256,p.payload_sha256,p.shape_sha256,"openai",MODEL,ctx["credential_ref"],c.credential_generation,c.configuration_sha256,c.expires_at)
        def gateway():
            v=SpecialistCanonicalReviewGateway(lambda:conn("customer_strategy_specialist_broker"),
               ctx["connection_factory"],k,lambda _:a.role_job,ctx["evidence"],ctx["manifest"],ctx["content"],launch,
               VaultCipher(lambda _:b"x"*32,"fixture-v1"),expected_database=dag.DB,enabled=True)
            # TLSFixture uses these exact reviewed inputs only to build the
            # local synthetic response, not as a production runtime seam.
            v.auth=a;v.plan=p
            return v
        g=gateway()
        with TLSFixture(g,fixture_key=KEY,response_id="resp_synthetic_canonical_"+role) as wire:
            result=wire.execute()
            check(role+"_actual_protected_canonical_tls_once",wire.calls==[True] and result.state=="REVIEW_PENDING"
                  and result.production is False and result.execution_authorized is False)
            check(role+"_actual_exact_response_custody",type(result.raw_response) is bytes and result.response_evidence is not None
                  and sha256(result.raw_response).hexdigest()==result.response_sha256 and sha256(result.normalized).hexdigest()==result.normalized_sha256)
            replay=OpenAISpecialistSharedReview(gateway(),wire.wire,True).execute(manifest=ctx["manifest"],content=ctx["content"])
            check(role+"_canonical_restart_no_retry",replay.state=="NOT_SENT" and wire.calls==[True])
        with ctx["admin"]() as d:
            row=d.execute("""SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT state FROM snapshot_v1.specialist_broker_consumed WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT response_sha256 FROM snapshot_v1.specialist_broker_observation WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT normalized_sha256 FROM snapshot_v1.specialist_broker_observation WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",
              (k.tenant,k.subject,k.job_id)*4).fetchone()
            check(role+"_exact_durable_dispatch_observation",row==(1,"OBSERVED",result.response_sha256,result.normalized_sha256))
        repo=ctx["repository"]
        try:denied=repo.reverify_dispatch(p.request,p.payload_sha256) is None
        except AttemptUnavailable:denied=True
        check(role+"_legacy_worker_postwire_reverify_denied",denied)
        try:rows=repo._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",
                (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,ctx["credential_ref"],c.configuration_sha256))
        except AttemptUnavailable:rows=[]
        check(role+"_legacy_worker_postwire_cipher_denied",rows==[])
        # Independent reconstruction from actual raw response bytes and trusted
        # separate approved evidence; no broker key, cost assertion, or fake
        # dispatch/observation. Synthetic local exact verified usage receipt.
        obs=ObservedSpecialistResponse(result.response_evidence,result.normalized_sha256,result.usage,result.state)
        independent=reconstruct_specialist_output(authority=a,manifest=ctx["manifest"],content=ctx["content"],
             evidence=ctx["evidence"],audit=lambda _:True,observed=obs,raw=result.raw_response)
        check(role+"_independent_exact_raw_before_usage",independent is not None and independent.normalized==result.normalized
          and result.usage.cost_microusd==result.usage.input_tokens+result.usage.output_tokens)
        ev=obs.evidence;u=obs.usage
        with conn("production_usage_reviewer") as d:
            d.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
            d.execute("""INSERT INTO snapshot_v1.production_usage_receipt(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
               response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
              (k.tenant,k.subject,k.job_id,ev.request_sha256,ev.payload_sha256,ev.configuration_sha256,ev.response_id_sha256,ev.response_sha256,ev.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd))
        final=run_observed_output_fixture(f,pins,authority=a,manifest=ctx["manifest"],content=ctx["content"],evidence=ctx["evidence"],
            raw=result.raw_response,observed=obs,repository=repo,claim=ctx["claim"],after_accepted=after_accepted)
        check(role+"_actual_independent_review_and_canonical_A15_accept",final.get("accepted") is True)
    lane=os.getenv("SMARTON_SPECIALIST_LANE","seven")
    contexts=setup.main(selected_roles=selected_roles,on_claim=per_role,after_setup=install,setup_only=True,same_run_copy=same_run_copy)
    n=len(contexts)
    with next(iter(contexts.values()))["admin"]() as d:
        check("selected_canonical_dispatch_and_observation",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.specialist_broker_observation)").fetchone()==(n,n))
        check("actual_independent_usage_no_settlement",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT sum(settled) FROM snapshot_v1.budget)").fetchone()==(n,0))
        check("selected_actual_independent_accepted",d.execute("SELECT count(*) FROM snapshot_v1.role_attempt a JOIN snapshot_v1.queue_job q ON (a.tenant_id,a.subject,a.job_id)=(q.tenant_id,q.subject,q.request_key) WHERE a.job_id LIKE 'sp1-%' AND a.state='REVIEW_PENDING' AND q.state='ACCEPTED' AND q.draft_sha256=a.output_sha256").fetchone()==(n,))
    print("SPECIALIST_CANONICAL_OUTPUT_RESULT "+str(len(CHECKS))+" unique checks PASS; roles="+str(n)+" actual_canonical_loopback_tls="+str(n)+" observation="+str(n)+" independently_accepted="+str(n)+" usage="+str(n)+" external=0 paid=0 actual_customer=false production=false synthetic_GM_history=true synthetic_A06_history="+str(not callable(same_run_copy)).lower()+" lane="+lane,flush=True)
if __name__=="__main__":
    real=socket.getaddrinfo
    def local_only(host,*args,**kwargs):
        if host!="127.0.0.1":raise AssertionError("non-loopback network forbidden")
        return real(host,*args,**kwargs)
    with patch("socket.getaddrinfo",side_effect=local_only):main()
