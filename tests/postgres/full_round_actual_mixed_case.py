"""Actual guarded mixed PG16 full-round projection, no fake accepted history.

Call once after existing actual canonical jobs have completed at the expected
stage. This fixture creates only a scoped reader and its private journal; no
queue mutations, role attempts, provider access, ad spend or raw output.
"""
import json, os
from pathlib import Path
from hashlib import sha256
from psycopg import sql
import w07_service_harness as pg
from customer_run_case import _logins
from internal.runtime.full_round_coordination import FullRoundCoordinator
ROOT=Path(__file__).resolve().parents[2]
BASE=frozenset(("GM","A01","A02","A13","A14","A06","A07","A08","A09","A10","A12"))
ALL=frozenset(("GM",*(f"A{i:02}" for i in range(1,15))))
READER="customer_strategy_full_round_reader"
def observe(ctx, *, expected_roles=BASE, media=False):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes" and os.getenv("SMARTON_FULL_ROUND_ACTUAL_MIXED_ONLY")=="yes"
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
    expected=frozenset(expected_roles)
    assert expected in (BASE,BASE|{"A04","A05"},ALL) and (media is True)==({"A04","A05"}<=expected)
    ad,cn,t,s,parent=ctx["admin"],ctx["db"],ctx["tenant"],ctx["subject"],ctx["parent"]
    checks=set()
    def check(n,ok):
        assert n not in checks and ok,n
        checks.add(n);print("ACTUAL_FULL_ROUND_PASS "+n,flush=True)
    def snapshot(c):
        return (c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE (tenant_id,subject)=(%s,%s) ORDER BY request_key",(t,s)).fetchall(),
                c.execute("SELECT to_jsonb(d) FROM snapshot_v1.production_dispatch d WHERE (tenant_id,subject)=(%s,%s) ORDER BY job_id",(t,s)).fetchall(),
                c.execute("SELECT to_jsonb(u) FROM snapshot_v1.production_usage_receipt u WHERE (tenant_id,subject)=(%s,%s) ORDER BY job_id",(t,s)).fetchall(),
                c.execute("SELECT to_jsonb(a) FROM snapshot_v1.artifact_receipt a WHERE (tenant_id,job_subject)=(%s,%s) ORDER BY job_key,receipt_id",(t,s)).fetchall())
    with ad() as c:
        before=snapshot(c)
        owner,until=c.execute("""SELECT p.owner_actor,least(p.expires_at,r.deadline) FROM snapshot_v1.customer_strategy_specialist_policy p JOIN snapshot_v1.customer_strategy_run r USING(tenant_id,subject,request_key) WHERE (p.tenant_id,p.subject,p.request_key)=(%s,%s,%s)""",(t,s,parent)).fetchone()
        check("actual_scope_original_owner_current",c.execute("SELECT EXISTS(SELECT FROM snapshot_v1.membership WHERE (tenant_id,subject)=(%s,%s) AND active AND member_role='customer_strategy_owner') AND %s>clock_timestamp()",(t,owner,until)).fetchone()==(True,))
        initial=c.execute("""SELECT m.stage,q.request_key,q.state,q.draft_sha256 FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
        WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s)""",(t,s,parent)).fetchall()
        check("actual_initial_five_accepted",len(initial)==5 and all(x[2]=="ACCEPTED" for x in initial))
        specs=c.execute("""SELECT m.role,q.request_key,q.state,q.draft_sha256 FROM snapshot_v1.customer_strategy_specialist_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
        WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s)""",(t,s,parent)).fetchall()
        check("actual_eight_canonical_map_once",len(specs)==8 and all(j=="sp1-"+parent+"-"+r and state==("ACCEPTED" if r in expected else "PLANNED") for r,j,state,d in specs))
        rows=initial+specs
        if media:
            mr=c.execute("""SELECT m.role,q.request_key,q.state,q.draft_sha256 FROM snapshot_v1.customer_strategy_media_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
              WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s)""",(t,s,parent)).fetchall()
            check("actual_media_map_once",len(mr)==2 and all(j=="md1-"+parent+"-"+r and state=="ACCEPTED" for r,j,state,d in mr))
            rows+=mr
            check("actual_media_private_fixture_custody",c.execute("""SELECT count(*) FROM media_v1.canonical_asset a JOIN snapshot_v1.queue_job q ON (a.tenant_id,a.subject,a.job_id,a.digest)=(q.tenant_id,q.subject,q.request_key,q.draft_sha256)
            WHERE (a.tenant_id,a.subject)=(%s,%s) AND a.job_id=ANY(%s) AND a.fixture_only AND q.state='ACCEPTED' AND a.digest=encode(sha256(a.content),'hex')""",(t,s,[j for r,j,st,d in mr])).fetchone()==(2,))
        check("actual_distinct_mapped_jobs",len(rows)==len({r for r,j,st,d in rows})==len({j for r,j,st,d in rows}))
        check("actual_exact_expected_accepted_roles",{r for r,j,st,d in rows if st=="ACCEPTED"}==expected)
        copy="copy1-"+ctx["jobs"]["A06"]
        check("actual_distinct_accepted_copy_child",c.execute("SELECT state,predecessor FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,copy)).fetchone()==("ACCEPTED",ctx["jobs"]["A06"]))
        for r,j,st,d in specs:
            check("one_attempt_dispatch_usage_"+r,c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",(t,s,j)*3).fetchone()==((1,1,1) if r in expected else (0,0,0)))
        check("materialized_copy_no_provider_attempt",c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,copy)).fetchone()==(0,))
        _logins(c,(READER,))
        c.execute(sql.SQL("ALTER ROLE {} SET jit=off").format(sql.Identifier(READER)));c.commit()
        source=(ROOT/"internal/db/full_round_coordination_v1.proposal.sql").read_text()
        c.execute(source,prepare=False);c.commit()
        body,pin=c.execute("SELECT prosrc,encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid='snapshot_v1.full_round_tick()'::regprocedure").fetchone()
        check("exact_projection_body_pin",body in source and sha256(body.encode()).hexdigest()==pin)
        check("reader_no_raw_queue_or_receipt_access",c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.queue_job','SELECT') AND NOT has_table_privilege(%s,'snapshot_v1.artifact_receipt','SELECT')",(READER,READER)).fetchone()==(True,))
        if media:
            check("reader_no_media_asset_bytes_access",c.execute("SELECT NOT has_any_column_privilege(%s,'media_v1.canonical_asset','SELECT')",(READER,)).fetchone()==(True,))
    coord=FullRoundCoordinator(lambda:cn(READER),expected_database=pg.DB,body_sha256=pin,enabled=True)
    check("default_off",FullRoundCoordinator(lambda:cn(READER),expected_database=pg.DB,body_sha256=pin).tick() is None)
    check("missing_scope_off",coord.tick() is None)
    with cn("snapshot_owner") as c:
        c.execute("INSERT INTO snapshot_v1.full_round_binding VALUES(%s,%s,%s,%s,%s,%s)",(READER,t,s,parent,owner,until))
    report=coord.tick()
    if report is None:
        with cn(READER) as c:
            raw=c.execute("SELECT snapshot_v1.full_round_tick()").fetchone()[0]
            print(json.dumps(dict(projection_diagnostic_status={r["role"]:r["state"] for r in raw} if type(raw) is list else None)),flush=True)
    check("actual_exact_public_projection",report is not None and len(report.roles)==16 and not report.live_ready)
    status=dict(report.roles)
    accepted={"EXACT_DRAFT_ACCEPTED","EXACT_FIXTURE_MEDIA_ACCEPTED"}
    check("actual_projection_accepted_roles",{r for r,v in status.items() if v in accepted}==expected)
    if media:check("actual_media_fixture_only_projection",all(status[r]=="EXACT_FIXTURE_MEDIA_ACCEPTED" for r in ("A04","A05")))
    check("actual_A15_independent_count",report.reviewed_count==len(expected) and report.required_reviews==15 and report.materialized_copy_verified and status["A15"]=="INDEPENDENT_REVIEWS")
    check("technical_complete_only_all_role_receipts",report.technical_round_complete==(expected==ALL))
    if expected==ALL:
        check("final_GM_release_gates_still_held",report.next_actions==("CHECK_FINAL_GM_AND_RELEASE_GATES",))
    else:
        check("partial_round_not_release_ready", "CHECK_FINAL_GM_AND_RELEASE_GATES" not in report.next_actions and "CHECK_EXISTING_QUEUE_AND_SOURCE_GATES" in report.next_actions)
    check("same_read_no_duplicate_jobs_or_journal",coord.tick()==report)
    with ad() as c:
        check("actual_one_durable_snapshot",c.execute("SELECT count(*) FROM snapshot_v1.full_round_journal").fetchone()==(1,))
        check("actual_projection_no_queue_dispatch_usage_receipt_writes",snapshot(c)==before)
    with cn("snapshot_owner") as c:
        c.execute("INSERT INTO snapshot_v1.full_round_revocation(reader_login) VALUES(%s)",(READER,))
    check("owner_revoke_reader_blocks",coord.tick() is None)
    print(json.dumps(dict(actual_full_round_projection=True,passed=len(checks),checks=sorted(checks),accepted_producing_roles=sorted(expected),
         a15_verified=report.reviewed_count,required=15,materialized_copy_verified=report.materialized_copy_verified,
         technical_round_complete=report.technical_round_complete,media_fixture_only=media,external_provider_calls=0,actual_customer=False,production=False,live_ready=False,profile="mixed_pg16_not_fresh115")),flush=True)
    return report
