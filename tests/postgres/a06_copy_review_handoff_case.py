"""Existing A06/A15 handoff boundary in a NEW disposable PG16 cluster.

A06's five-language controlled-reference draft is assembled by existing code;
canonical queue/artifact receipts and independent actors are real PostgreSQL.
This is a fixture-driven component composition, NOT an A06/A15 executable
agent, managed dispatcher stage, model/provider invocation, or live customer.
No existing DB may be selected. This script starts its own Unix-only cluster.
"""
from __future__ import annotations
import argparse
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from internal.skills.loader import ReviewedSkillLoader, ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.role_envelope import ArtifactInput,RoleJob,Handoff
from internal.skills.model_output import OutputPolicy,normalize_reply
from internal.skills.localized_content import ApprovedFragment,LocalizedCopyAuthority,_canonical,_LOCALES

WORDS={
    "en":("Explore colors","A colorful practice page","Learn more"),
    "ru":("Изучайте цвета","Красочная страница для практики","Узнать больше"),
    "uk":("Вивчайте кольори","Кольорова сторінка для практики","Дізнатися більше"),
    "tr":("Renkleri keşfedin","Renkli bir alıştırma sayfası","Daha fazlasını öğrenin"),
    "ar":("استكشف الألوان","صفحة تدريب ملونة","اعرف المزيد"),
}
KINDS=("headline","body","cta")
FIXTURE_ROLES=("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
    "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
    "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
    "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review",
    "recovery_operator","recovery_auditor","role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker",
    "role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker",
    "production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer",
    "ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime",
    "vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver",
    "tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")
def pin(value):return sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()
def reviewed():
    root=ROOT/"internal/skills";directory=root/"static_envelope_review"
    manifest=(directory/"manifest.json").read_bytes();content={};entries={}
    for e in json.loads(manifest)["skills"]:
        entries[e["roles"][0]]=e
        for path in (root/"candidates"/(e["skill"]+".json"),root/"candidates"/(e["skill"]+".envelope.json"),
                     directory/(e["roles"][0]+".receipt.json")):
            data=path.read_bytes();content[pin(data)]=data
    loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True)
    def load(role):
        e=entries[role];return loader.load(role,e["skill"],e["version"],e["digest"])
    return load

def policy(contract,tenant,actor,inputs,handoffs=()):
    job=RoleJob(tenant,tuple(inputs),tuple(handoffs),actor)
    return OutputPolicy(contract,frozenset(x.id for x in inputs),frozenset(x.digest for x in inputs),
                        frozenset(x.id for x in handoffs),frozenset({"gpt-primary"}),job)
def proposal(p,action,target=None):
    return dict(result_schema_version=1,status="DRAFT",evidence_ids=sorted(p.evidence_ids),
       proposed_actions=[{"action":action,"artifact_hash":target}],artifact_hashes=[] if target is None else [target],
       confidence=.8,blockers=[],next_task_proposals=sorted(p.next_task_ids))
def denied(fn):
    try:fn()
    except (ContractDenied,ValueError):return True
    return False

def exercise():
    import w07_service_harness as pg
    from internal.db.migration_authority import migrate,_PLAN
    from internal.queue.postgres import PostgresQueue
    from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
    from internal.contracts.service import Context,Submission
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    # Reuse the existing fixture DB name; pg.connect binds it in its default argument.
    pg.ROLES.update({r:"fixture_"+secrets.token_hex(18) for r in set(pg.ROLES)|set(FIXTURE_ROLES)})
    with pg.admin_connect() as db:
        expect("actual_pg16",160000<=int(db.execute("SHOW server_version_num").fetchone()[0])<170000,True)
        expect("unix_socket_no_tcp",db.execute("SELECT inet_server_addr() IS NULL, current_setting('listen_addresses')").fetchone(),(True,""))
        expect("fresh_no_fixture_roles",db.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(list(pg.ROLES),)).fetchone(),(0,))
        expect("fresh_no_fixture_database",db.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(pg.DB,)).fetchone(),(0,))
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    with db("snapshot_owner") as conn:
        expect("canonical_migrations",migrate(conn,expected_database=pg.DB)["applied"],[v for v,_,_ in _PLAN])
    pg.seed()
    memberships=(("copy-producer","artifact_producer_A06"),("copy-reviewer","artifact_reviewer_A15"),
                 ("copy-evidence","artifact_evidence"),("social-consumer","artifact_producer_A03"))
    for t in ("Lale","Çam"):
        with db("snapshot_seed") as conn:
            pg.bind(conn,t)
            for person,role in memberships:
                conn.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(t,person,role))
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    tenant="Lale";subject="Okur";ctx=Context(tenant,subject,True,True)
    loader=reviewed();a06=loader("A06");a15=loader("A15")
    expect("a06_contract_exact_draft_only",a06.allowed_proposals,frozenset({"draft_copy"}))
    expect("a15_contract_exact_review_only",a15.allowed_proposals,frozenset({"review_exact_artifact"}))
    refs=[ArtifactInput(k,tenant,k,pin("fixture:"+k),prov,None,True) for k,prov,_,_ in a06.envelope.inputs]
    input_by_kind={x.kind:x for x in refs}
    p=policy(a06,tenant,"copy-producer",refs,(Handoff("review-next","A15"),))
    draft_proposal=proposal(p,"draft_copy")
    normalized=normalize_reply(_canonical(draft_proposal),p,route="gpt-primary")
    expect("a06_proposal_not_content_or_execution",(normalized["status"],normalized["role"],normalized["usage"]),("DRAFT","A06",None))
    expect("a06_free_text_injection_denied",denied(lambda:normalize_reply(_canonical({**draft_proposal,"text":"Invented claim"}),p,route="gpt-primary")),True)
    expect("a06_cross_role_denied",denied(lambda:normalize_reply(_canonical(proposal(p,"draft_paid_acquisition_plan")),p,route="gpt-primary")),True)
    facts=input_by_kind["versioned_product_facts"].digest;offer=input_by_kind["approved_offer"].digest
    fragments=tuple(ApprovedFragment(f"{lang}-{kind}",tenant,lang,kind,"approved_nonclaim",
        WORDS[lang][i],facts,offer,200,True) for lang in _LOCALES for i,kind in enumerate(KINDS))
    campaign="copy-fixture"
    manifest=pin(_canonical({"tenant":tenant,"campaign":campaign,"policy":offer,
                   "fragments":sorted((f.fragment_id,f.digest) for f in fragments)}))
    audits=[]
    # Explicit trusted fixture callback; no model, no persisted registry in product.
    copy=LocalizedCopyAuthority(tenant=tenant,campaign=campaign,approved_policy_sha256=offer,
        fragments=fragments,expected_manifest_sha256=manifest,clock=lambda:100,
        current_manifest=lambda:manifest,audit=lambda row:audits.append(row) or True)
    plan={"schema":1,"campaign":campaign,"variants":[{"locale":lang,"headline":lang+"-headline",
          "body":[lang+"-body"],"cta":lang+"-cta"} for lang in _LOCALES]}
    draft=copy.assemble(_canonical(plan))
    # Independent deterministic fixture validation of actual returned bytes:
    # compare against expected translations, digest, policy and all exact refs.
    payload=json.loads(draft.content)
    expected=[{"locale":lang,"headline":WORDS[lang][0],"body":[WORDS[lang][1]],"cta":WORDS[lang][2],
        "references":[lang+"-headline",lang+"-body",lang+"-cta"]} for lang in _LOCALES]
    expect("five_language_assembled_actual_bytes",payload["variants"],expected)
    expect("draft_only_localized_output",(draft.state,payload["status"],payload["audience"]),("REVIEW_PENDING","REVIEW_PENDING","adult_guardians"))
    expect("actual_digest_and_receipt",(pin(draft.content),audits[0]["draft_sha256"],len(audits[0]["references"])),(draft.digest,draft.digest,15))
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    artifacts=ArtifactAuthority(factory("artifact_writer"),factory("artifact_evidence_writer"),factory("artifact_reviewer"),
        factory("artifact_reader"),expected_database=pg.DB)
    def actor(name,role,t=tenant):return ArtifactActor(t,name,role,True)
    producer=actor("copy-producer","A06");reviewer=actor("copy-reviewer","A15");tester=actor("copy-evidence","EVIDENCE");consumer=actor("social-consumer","A03")
    expect("queue_fixture_submit",queue.submit(ctx,"copy"),Submission.COMMITTED)
    lease=queue.claim(tenant,subject,"copy",producer.actor_id,seconds=60)
    expect("queue_fixture_actual_lease",lease.generation,1)
    job=ArtifactJob(subject,"copy",lease.generation)
    expect("queue_actual_copy_digest",queue.finish(tenant,subject,"copy",producer.actor_id,lease.generation,draft.digest),True)
    expect("wrong_version_receipt_denied",artifacts.record_draft(producer,job,"copy-bad","A06_fact_checked_copy",pin("mutated")),"denied")
    expect("role_boundary_denied",artifacts.record_draft(producer,job,"copy-bad-role","GM_strategy",draft.digest),"denied")
    expect("actual_a06_receipt",artifacts.record_draft(producer,job,"copy-artifact","A06_fact_checked_copy",draft.digest),"registered")
    expect("actual_a06_receipt_exact_replay",artifacts.record_draft(producer,job,"copy-artifact","A06_fact_checked_copy",draft.digest),"replay")
    target=artifacts.read(reviewer,job,"copy-artifact",review_target=True)
    expect("a15_reads_immutable_exact_copy",(target.digest,target.producer_id,target.producer_role,target.provenance),
        (draft.digest,producer.actor_id,"A06","IMMUTABLE_ARTIFACT"))
    expect("producer_cannot_read_review_target",artifacts.read(producer,job,"copy-artifact",review_target=True),None)
    test_digest=pin(_canonical({"digest":draft.digest,"validated_variants":expected,"fixture_only":True}))
    expect("bad_evidence_target_denied",artifacts.record_verified_test(tester,job,"copy-tests-bad",test_digest,replace(target,digest=pin("mutated")),verified_test=True),"denied")
    expect("actual_test_evidence",artifacts.record_verified_test(tester,job,"copy-tests",test_digest,target,verified_test=True),"registered")
    proof=artifacts.read(reviewer,job,"copy-tests")
    expect("a15_reads_exact_test_receipt",proof.target_sha256,draft.digest)
    review_inputs=[target.to_role_input(),proof.to_role_input()]
    for k,prov,_,required in a15.envelope.inputs:
        if k not in {"immutable_artifact_version","exact_test_evidence"} and required:
            review_inputs.append(ArtifactInput(k,tenant,k,pin("fixture-review:"+k),prov,None,True))
    rp=policy(a15,tenant,reviewer.actor_id,review_inputs)
    review_proposal=normalize_reply(_canonical(proposal(rp,"review_exact_artifact",draft.digest)),rp,route="gpt-primary")
    expect("a15_exact_target_proposal_not_verdict",(review_proposal["status"],review_proposal["proposed_actions"][0]["artifact_hash"],review_proposal["usage"]),("DRAFT",draft.digest,None))
    expect("a15_self_review_denied",denied(lambda:policy(a15,tenant,producer.actor_id,review_inputs)),True)
    expect("a15_wrong_version_proposal_denied",denied(lambda:normalize_reply(_canonical(proposal(rp,"review_exact_artifact",pin("mutated"))),rp,route="gpt-primary")),True)
    expect("downstream_waits_for_review",queue.submit(ctx,"social",predecessor="copy"),Submission.COMMITTED)
    expect("downstream_no_claim_before_accept",queue.claim(tenant,subject,"social",consumer.actor_id,seconds=60),None)
    review_digest=pin(_canonical({"target":draft.digest,"test":proof.digest,"verdict":"PASS","fixture_only":True}))
    expect("unverified_review_denied",artifacts.record_independent_review(reviewer,job,"copy-verdict-bad",review_digest,target,proof,"PASS",independently_verified=False),"denied")
    expect("actual_independent_review_receipt",artifacts.record_independent_review(reviewer,job,"copy-verdict",review_digest,target,proof,"PASS",independently_verified=True),"registered")
    expect("queue_accept_separate_from_artifact_verdict",queue.accept(tenant,subject,"copy",reviewer.actor_id,draft.digest),True)
    next_lease=queue.claim(tenant,subject,"social",consumer.actor_id,seconds=60)
    expect("downstream_claim_after_exact_accept",next_lease.generation,1)
    downstream=ArtifactJob(subject,"social",next_lease.generation)
    copy_ref=artifacts.read(consumer,downstream,"copy-artifact");verdict=artifacts.read(consumer,downstream,"copy-verdict")
    expect("downstream_exact_copy_and_independent_verdict",(copy_ref.digest,copy_ref.producer_id,verdict.target_sha256,
        verdict.producer_id,verdict.reviewer_id,verdict.verdict),(draft.digest,producer.actor_id,draft.digest,producer.actor_id,reviewer.actor_id,"PASS"))
    # Existing canonical A03 intake is a real predecessor receipt, not an
    # executable social agent. The actual copy+verdict alone lacks GM's brief.
    a03=loader("A03")
    expect("a03_exact_required_inputs",
        {k for k,_,_,required in a03.envelope.inputs if required},
        {"GM_strategy_brief","A06_fact_checked_copy","A15_exact_artifact_verdict"})
    try:policy(a03,tenant,consumer.actor_id,(copy_ref.to_role_input(),verdict.to_role_input()))
    except ContractDenied as exc:expect("a03_actual_receipts_missing_gm_denied",str(exc),"required_artifact")
    else:raise AssertionError("A03 copy and verdict substituted for GM")
    # Negative canonical write test only. Do not finish the queue or manufacture
    # any social calendar, provider output or accepted artifact.
    expect("a03_premature_draft_receipt_denied",artifacts.record_draft(consumer,downstream,"social-not-generated","A03_social_calendar",pin("never-produced")),"denied")
    with pg.admin_connect(db=pg.DB) as conn:
        expect("a03_no_output_or_attempt",conn.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE actor_role='A03'),
          (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id='social'),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id='social')""").fetchone(),(0,0,0))
    expect("wrong_tenant_receipt_denied",artifacts.read(actor("social-consumer","A03","Çam"),downstream,"copy-artifact"),None)
    with db("snapshot_revoke") as conn:
        pg.bind(conn,tenant)
        expect("reviewer_revocation_committed",conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject=%s",(reviewer.actor_id,)).rowcount,1)
    expect("revoked_reviewer_denies_downstream_copy",artifacts.read(consumer,downstream,"copy-artifact"),None)
    with db("snapshot_owner") as conn:
        expect("catalog_unchanged",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"scope":"real PG16 generic A06 copy receipt/A15 independent review/A03 predecessor read only","passed":len(checks),
        "checks":checks,"failed":0,"local_copy_fixture":True,"role_model_calls":0,"external_calls":0,"managed_role_added":False,
        "role_worker_processes":0,"actual_customer":False,"production":False},ensure_ascii=True,sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-bin",required=True,type=Path)
    args=parser.parse_args();pgbin=args.pg_bin.resolve()
    if os.environ.get("SMARTON_A06_COPY_DISPOSABLE_ONLY")!="1":
        raise SystemExit("disposable test authorization required")
    version=subprocess.check_output([str(pgbin/"postgres"),"--version"],text=True)
    if "PostgreSQL) 16." not in version:raise SystemExit("require real PG16 binaries")
    with tempfile.TemporaryDirectory(prefix="smarton-a06-copy-") as d:
        root=Path(d);data=root/"data";sock=root/"socket";sock.mkdir(mode=0o700)
        password=secrets.token_urlsafe(32);pw=root/"pw";pw.write_text(password+"\n");pw.chmod(0o600)
        env=dict(os.environ)
        for k in tuple(env):
            if k.startswith("PG"):env.pop(k)
        env["PATH"]=str(pgbin)+os.pathsep+env["PATH"]
        def cmd(*a):
            p=subprocess.run([str(pgbin/a[0]),*map(str,a[1:])],env=env,capture_output=True,timeout=35)
            if p.returncode:raise RuntimeError("fixture PostgreSQL: "+a[0]+" "+p.stderr.decode(errors="replace")[-500:]+" "+((root/"server.log").read_text(errors="replace")[-700:] if (root/"server.log").exists() else ""))
        cmd("initdb","-D",data,"-U","smarton_ci","--auth=scram-sha-256","--pwfile",pw,"--no-locale","--encoding=UTF8")
        pw.unlink()
        cmd("pg_ctl","-D",data,"-l",root/"server.log","-w","-o",f"-c listen_addresses='' -c unix_socket_directories='{sock}' -p 5432","start")
        prior={k:v for k,v in os.environ.items() if k.startswith("PG")}
        for key in prior:del os.environ[key]
        os.environ.update({"PGHOST":str(sock),"PGPORT":"5432","PGUSER":"smarton_ci","PGPASSWORD":password})
        try:exercise()
        finally:
            for key in tuple(os.environ):
                if key.startswith("PG"):del os.environ[key]
            os.environ.update(prior)
            cmd("pg_ctl","-D",data,"-w","-m","fast","stop")
if __name__=="__main__":main()
