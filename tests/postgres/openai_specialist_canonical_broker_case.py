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
ROOT=Path(__file__).resolve().parents[2]
CHECKS=set()
KEY="sk-smarton_fixture_only_not_a_provider_key"
def check(label,ok):
    if label in CHECKS or not ok:raise AssertionError(label)
    CHECKS.add(label);print("PASS "+label,flush=True)
def main():
    assert os.getenv("SMARTON_SPECIALIST_BROKER_DISPOSABLE")=="yes"
    def install(f):
        with f["admin"]() as c:
            c.execute("CREATE ROLE customer_strategy_specialist_broker LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL")
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO customer_strategy_specialist_broker").format(sql.Identifier(dag.DB)))
            for k in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                c.execute(sql.SQL("ALTER ROLE customer_strategy_specialist_broker SET {}=0").format(sql.Identifier(k)))
            c.commit()
            c.execute((ROOT/"internal/db/openai_specialist_canonical_broker_v1.proposal.sql").read_text(),prepare=False);c.commit()
            check("broker_default_empty_canonical",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.specialist_broker_binding),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone()==(0,0))
            check("broker_preserves_original_transport_catalog",c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()==(True,))
            check("broker_private_metadata_no_raw_acl",c.execute("""SELECT NOT has_table_privilege('customer_strategy_specialist_broker','snapshot_v1.specialist_broker_binding','SELECT'),
              NOT has_table_privilege('customer_strategy_specialist_broker','snapshot_v1.customer_api_vault','SELECT'),
              NOT has_function_privilege('customer_strategy_specialist_broker','snapshot_v1.specialist_broker_consume_and_cipher(text,text,text,text,bigint,bytea)','EXECUTE')""").fetchone()==(True,True,True))
    def per_role(role,ctx):
        a=ctx["authority"];p=ctx["plan"];c=ctx["candidate"];k=a.key;f=ctx["dag"];conn=ctx["connect"]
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
    lane=os.getenv("SMARTON_SPECIALIST_LANE","seven")
    contexts=setup.main(on_claim=per_role,after_setup=install,setup_only=True)
    n=len(contexts)
    with next(iter(contexts.values()))["admin"]() as d:
        check("selected_canonical_dispatch_and_observation",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.specialist_broker_observation)").fetchone()==(n,n))
        check("no_usage_or_settlement_before_independent_review",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT sum(settled) FROM snapshot_v1.budget)").fetchone()==(0,0))
    print("SPECIALIST_CANONICAL_BROKER_RESULT "+str(len(CHECKS))+" unique checks PASS; roles="+str(n)+" actual_canonical_loopback_tls="+str(n)+" observation="+str(n)+" usage=0 external=0 paid=0 actual_customer=false production=false synthetic_GM_and_A06_history=true lane="+lane,flush=True)
if __name__=="__main__":
    real=socket.getaddrinfo
    def local_only(host,*args,**kwargs):
        if host!="127.0.0.1":raise AssertionError("non-loopback network forbidden")
        return real(host,*args,**kwargs)
    with patch("socket.getaddrinfo",side_effect=local_only):main()
