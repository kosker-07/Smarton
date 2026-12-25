"""Actual disposable PG16 independent enrollment gate; no materialization."""
import json,os,secrets,time
from psycopg import sql
from internal.skills.role_attempts import _digest
import w07_service_harness as pg

def run(admin,db,repo,planned,authority,accepted,producers):
    assert os.getenv("GM_ENROLLMENT_GATE_ONLY")=="yes"
    assert (authority.key.tenant,authority.key.subject,authority.key.worker_actor)==("Lale","Okur","gm-worker")
    k=authority.key
    roles=("gm_plan_projector","gm_plan_owner_approver","gm_plan_source_approver")
    checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    with admin() as c:
        assert c.execute("SELECT current_database(),session_user").fetchone()==("smarton_w07_service","smarton_ci")
        for role in roles:
            pg.ROLES[role]="fixture_"+secrets.token_hex(24)
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        c.execute((pg.ROOT/"internal/db/gm_commitment_enrollment_v1.proposal.sql").read_text(),prepare=False)
    def gate():
        with db(roles[0]) as c:return c.execute("SELECT * FROM gm_commitment_v1.locked_enrollment()").fetchall()
    def decide(role,sha,action="approve"):
        with db(role) as c:return c.execute("SELECT gm_commitment_v1.decide(%s,%s)",(sha,action)).fetchone()[0]
    check("no_enrollment_default_off",gate()==[])
    sources=[]
    for ref in sorted(authority.role_job.inputs,key=lambda r:r.kind):
        if ref.kind in accepted:
            sj,gen,receipt,digest=accepted[ref.kind]
            assert (receipt,digest)==(ref.id,ref.digest)
            sources.append([ref.kind,ref.id,ref.digest,sj,gen,producers[ref.kind]])
        else:sources.append([ref.kind,ref.id,ref.digest,None,None,None])
    expiry=min(planned.expires_at,int(time.time())+120)
    with admin() as c:
        c.execute("""INSERT INTO gm_commitment_v1.enrollment(tenant,subject,job,worker,generation,scope,provider,model,seal,source_tuple,authority_sha,expiry,sources)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
          (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.provider,authority.model,
           planned.seal_sha256,planned.source_tuple_sha256,_digest(authority),expiry,json.dumps(sources)))
        sha=c.execute("SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e").fetchone()[0]
    check("enrolled_without_decisions_denied",gate()==[])
    with db(roles[0]) as c:
        acl=c.execute("""SELECT NOT has_schema_privilege(current_user,'snapshot_v1','USAGE'),
         NOT has_table_privilege(current_user,'gm_commitment_v1.enrollment','SELECT,INSERT,UPDATE,DELETE'),
         NOT has_function_privilege(current_user,'gm_commitment_v1.decide(text,text)','EXECUTE')""").fetchone()
        check("planner_no_source_or_self_approval_acl",acl==(True,True,True))
    check("wrong_owner_hash_denied",not decide(roles[1],"1"*64))
    check("owner_approved_once",decide(roles[1],sha) and not decide(roles[1],sha))
    check("one_independent_decision_insufficient",gate()==[])
    check("source_approved_once",decide(roles[2],sha) and not decide(roles[2],sha))
    check("no_exact_a13_downstream_consent_denied",gate()==[])
    sj,gen,rid,digest=accepted["A13_attribution_evidence"]
    with db("a13_consent_approver") as c:
        ok=c.execute("SELECT snapshot_v1.a13_approve_result(%s,%s,%s,%s,%s,'GM',%s,%s,%s,%s,true)",
          (k.tenant,k.subject,sj,gen,digest,k.job_id,k.lease_generation,authority.model,expiry+30)).fetchone()[0]
    check("independent_exact_a13_downstream_model_consent",ok is True)
    check("sealed_planned_exact_enrollment_metadata_only",gate()==[(sha,planned.seal_sha256,planned.source_tuple_sha256,expiry,False)])
    if os.getenv('GM_CUSTODY_GATE_ONLY')=='yes':
        from gm_storage_custody_probe import run as custody_probe
        custody_probe(admin,db,repo,authority,sha)
        return
    check("canonical_preclaim_raw_still_denied",repo.resolve(k,authority.scope_grant_id)==())
    check("owner_cannot_revoke_other_hash",not decide(roles[1],"2"*64,"revoke"))
    with db("production_provider_revoker") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
        check("actual_predecessor_revoked",c.execute("UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,accepted["A02_market_matrix"][0],accepted["A02_market_matrix"][1])).rowcount==1)
    check("actual_predecessor_revocation_denies_gate",gate()==[])
    check("independent_source_revocation",decide(roles[2],sha,"revoke") and not decide(roles[2],sha,"revoke"))
    check("revoked_enrollment_denied",gate()==[])
    with admin() as c:
        counts=c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,k.job_id,k.job_id)).fetchone()
        check("no_gm_hold_attempt_or_dispatch",counts==(0,0,0))
    print(json.dumps({"gm_locked_enrollment_pg16":True,"checks":checks,"passed":len(checks),"source_access_authorized":False,"external_provider_calls":0}))
