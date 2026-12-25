"""Actual disposable PG16 independent enrollment gate; no materialization."""
import json,os,secrets,time
from psycopg import sql
from internal.skills.role_attempts import _digest
import w07_service_harness as pg

def run(admin,db,repo,planned,authority,accepted,producers,session_digest=None):
    profile_only=os.getenv('GM_PROFILE_PARITY_ONLY')=='yes'
    assert os.getenv("GM_ENROLLMENT_GATE_ONLY")=="yes"
    assert (authority.key.tenant,authority.key.subject,authority.key.worker_actor)==("Lale","Okur","gm-worker")
    k=authority.key
    roles=("gm_plan_projector","gm_plan_owner_approver","gm_plan_source_approver")
    checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    up=(pg.ROOT/"internal/db/gm_commitment_enrollment_v1.proposal.sql").read_text()
    down=(pg.ROOT/"internal/db/gm_commitment_enrollment_v1_down.proposal.sql").read_text()
    def catalog(c):
        return c.execute("""SELECT
          (SELECT md5(string_agg(pg_get_functiondef(p.oid)||coalesce(p.proacl::text,'')||p.proowner::text,'' ORDER BY p.oid::regprocedure::text))
             FROM pg_proc p WHERE p.pronamespace IN ('snapshot_v1'::regnamespace,'profile_v1'::regnamespace) AND p.prokind='f'),
          (SELECT md5(string_agg(p::text,'' ORDER BY p.schemaname,p.tablename,p.policyname)) FROM pg_policies p WHERE p.schemaname IN ('snapshot_v1','profile_v1')),
          (SELECT md5(string_agg(c.relname||coalesce(c.relacl::text,'')||c.relrowsecurity::text||c.relforcerowsecurity::text,'' ORDER BY c.relnamespace,c.relname))
             FROM pg_class c WHERE c.relnamespace IN ('snapshot_v1'::regnamespace,'profile_v1'::regnamespace)),
          (SELECT md5(string_agg(n.nspname||coalesce(n.nspacl::text,''),'' ORDER BY n.nspname)) FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1'))
          """).fetchone()
    with admin() as c:
        assert c.execute("SELECT current_database(),session_user").fetchone()==("smarton_w07_service","smarton_ci")
        for role in roles:
            pg.ROLES[role]="fixture_"+secrets.token_hex(24)
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        before=catalog(c)
        c.commit()
        c.execute(up,prepare=False)
        c.execute(down,prepare=False)
        check("empty_reverse_removes_only_new_schema",c.execute("SELECT to_regnamespace('gm_commitment_v1') IS NULL").fetchone()==(True,))
        check("empty_reverse_preserves_canonical_catalog",catalog(c)==before)
        c.commit()
        c.execute(up,prepare=False)
        check("empty_reapply_success",c.execute("SELECT count(*) FROM gm_commitment_v1.enrollment").fetchone()==(0,))
        if profile_only:
            profile_up=(pg.ROOT/"internal/db/gm_commitment_profile_parity_v1.proposal.sql").read_text()
            profile_down=(pg.ROOT/"internal/db/gm_commitment_profile_parity_v1_down.proposal.sql").read_text()
            prior=catalog(c);c.commit()
            c.execute(profile_up,prepare=False);c.execute(profile_down,prepare=False)
            check("profile_seam_empty_reverse_preserves_catalog",catalog(c)==prior)
            c.commit();c.execute(profile_up,prepare=False)
    def parity():
        with db(roles[0]) as c:return c.execute("SELECT * FROM gm_commitment_v1.profile_parity()").fetchall()
    def gate():
        with db(roles[0]) as c:return c.execute("SELECT * FROM gm_commitment_v1.locked_enrollment()").fetchall()
    def decide(role,sha,action="approve"):
        with db(role) as c:return c.execute("SELECT gm_commitment_v1.decide(%s,%s)",(sha,action)).fetchone()[0]
    check("no_enrollment_default_off",gate()==[])
    if profile_only:check("profile_seam_default_off",parity()==[])
    sources=[]
    for ref in sorted(authority.role_job.inputs,key=lambda r:r.kind):
        if ref.kind in accepted:
            sj,gen,receipt,digest=accepted[ref.kind]
            assert (receipt,digest)==(ref.id,ref.digest)
            sources.append([ref.kind,ref.id,ref.digest,sj,gen,producers[ref.kind]])
        else:sources.append([ref.kind,ref.id,ref.digest,None,None,None])
    expiry=min(planned.expires_at,int(time.time())+120)
    if os.getenv("GM_FULL_SOURCE_PARITY_ONLY")=="yes":
        # Separate actual fictional enrollment is bounded by the earliest
        # canonical proof and actual upstream deadlines/consents, not an
        # arbitrary 120s fixture timer. Never extend any grant, source or lease.
        a01=accepted["A01_competitor_profile"];a02=accepted["A02_market_matrix"];a13=accepted["A13_attribution_evidence"];a14=accepted["A14_performance_report"]
        with admin() as c:
            bounds=c.execute("""SELECT
              (SELECT min(floor(extract(epoch FROM deadline))::bigint) FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s::text[])),
              (SELECT min(consent_until) FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s),
              (SELECT min(consent_until) FROM snapshot_v1.a02_source_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s),
              (SELECT min(consent_until) FROM snapshot_v1.a13_provider_consent WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s),
              (SELECT min(consent_until) FROM snapshot_v1.a14_history_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s),
              (SELECT min(expires_epoch) FROM snapshot_v1.a01_public_derived_consent WHERE tenant_id=%s AND subject=%s AND target_job=%s AND target_generation=%s),
              (SELECT min(floor(extract(epoch FROM expires_at))::bigint) FROM snapshot_v1.a14_aggregate_handoff WHERE tenant_id=%s AND subject=%s AND target_job=%s)
              """,(k.tenant,k.subject,[a01[0],a02[0],a13[0],a14[0]],
                     k.tenant,k.subject,a01[0],a01[1],k.tenant,k.subject,a02[0],a02[1],
                     k.tenant,k.subject,a13[0],a13[1],k.tenant,k.subject,a14[0],a14[1],
                     k.tenant,k.subject,a02[0],a02[1],k.tenant,k.subject,a14[0])).fetchone()
        assert all(type(v) is int for v in bounds)
        expiry=min(planned.expires_at,*bounds)
        assert expiry>time.time()
        print(json.dumps({"full_source_fixture_enrollment_remaining_seconds":expiry-int(time.time())}))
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
    with admin() as c:
        prior=catalog(c);c.commit()
        try:c.execute(down,prepare=False)
        except Exception as exc:
            primary=exc.diag.message_primary
            c.rollback()
            check("populated_reverse_refused",primary=="GM commitment enrollment or decisions exist")
        else:raise AssertionError("populated reverse accepted")
        check("populated_reverse_preserves_decisions_and_catalog",catalog(c)==prior and
              c.execute("SELECT (SELECT count(*) FROM gm_commitment_v1.enrollment),(SELECT count(*) FROM gm_commitment_v1.decision)").fetchone()==(1,2))
    check("no_exact_a13_downstream_consent_denied",gate()==[])
    sj,gen,rid,digest=accepted["A13_attribution_evidence"]
    with db("a13_consent_approver") as c:
        ok=c.execute("SELECT snapshot_v1.a13_approve_result(%s,%s,%s,%s,%s,'GM',%s,%s,%s,%s,true)",
          (k.tenant,k.subject,sj,gen,digest,k.job_id,k.lease_generation,authority.model,expiry+30)).fetchone()[0]
    check("independent_exact_a13_downstream_model_consent",ok is True)
    check("sealed_planned_exact_enrollment_metadata_only",gate()==[(sha,planned.seal_sha256,planned.source_tuple_sha256,expiry,False)])
    if os.getenv("GM_FULL_SOURCE_PARITY_ONLY")=="yes":
        from gm_full_source_parity_probe import run as full_source_probe
        full_source_probe(admin,db,repo,authority,sha,accepted,session_digest)
        return
    if os.getenv("GM_TX_WITNESS_ONLY")=="yes":
        from gm_tx_witness_probe import run as witness_probe
        witness_probe(admin,db,authority,sha)
        return
    if profile_only:
        with db(roles[0]) as c:
            acl=c.execute("""SELECT NOT has_schema_privilege(current_user,'profile_v1','USAGE'),
             NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='profile_v1' AND p.proname='gm_plan_locked_profile_payloads' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
             NOT has_function_privilege(current_user,'gm_commitment_v1.profile_scope()','EXECUTE'),
             NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='profile_v1' AND p.proname='gm_plan_locked_profile_payloads' AND has_function_privilege('snapshot_owner',p.oid,'EXECUTE'))""").fetchone()
            check("profile_raw_owner_only_no_projector_or_snapshot_owner",acl==(True,True,True,True))
        known={x[0]:x[2] for x in sources}
        check("profile_exact_canonical_brand_goals_cap_digest_parity",parity()==[(sha,known["versioned_brand_facts"],known["approved_goals_caps"],expiry,False)])
        check("profile_repeated_digest_parity",parity()==[(sha,known["versioned_brand_facts"],known["approved_goals_caps"],expiry,False)])
        with admin() as c:
            version=c.execute("SELECT brand_version FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=%s AND subject=%s AND job_id=%s",(k.tenant,k.subject,k.job_id)).fetchone()[0]
        aid=secrets.token_bytes(32)
        with db("profile_approver") as c:
            check("actual_brand_revocation_approved",c.execute("SELECT profile_v1.approve_revoke(%s,%s,'brand',%s,300)",(session_digest,aid,version)).fetchone()==(True,))
        with db("profile_writer") as c:
            check("actual_brand_profile_revoked",c.execute("SELECT status FROM profile_v1.revoke_profile(%s,%s,'brand',%s)",(session_digest,aid,version)).fetchone()==(200,))
        check("profile_revocation_denies_parity_even_with_metadata_gate",parity()==[] and gate()==[(sha,planned.seal_sha256,planned.source_tuple_sha256,expiry,False)])
        check("canonical_profile_preclaim_also_revoked",repo.proof(k,authority.scope_grant_id,"PLANNED") is None)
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
    print(json.dumps({"gm_locked_enrollment_pg16":True,"checks":checks,"passed":len(checks),"source_access_authorized":False,"external_provider_calls":0,"profile_owner_internal_digest_parity":profile_only}))
