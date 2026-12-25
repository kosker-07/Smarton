"""Disposable continuation from actual receipts, NOT the historical GM fixture.

No source creation, no applicant approval, no role grant/attempt/provider
approval and no launch. Positive continuation must receive an original
independently approved and claimed lease from the existing custody broker.
"""
import os
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import w07_service_harness as pg
from gm_actual_same_catalog_sources import project

@dataclass(frozen=True)
class ActualProjection:
    tenant: str
    subject: str
    job: str
    source_sha: str
    digests: tuple

def before_original_claim(admin,t,s,root):
    assert os.getenv('GITHUB_ACTIONS')=='true'
    assert os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    value=project(admin,t,s,root)
    if value is None:return None
    rows,source,store,raw=value
    # Never replay a historical synthetic bundle or insert a fabricated fourth.
    if len(rows)!=6 or len(raw)!=6 or any(sha256(raw[r[0]]).hexdigest()!=r[2] for r in rows):return None
    return ActualProjection(t,s,root,source,tuple(tuple(r) for r in rows))

def after_original_claim(conn,projection,scope,generation=1):
    # Only an already-issued, TLS verified, original hold-writer login.
    # No caller can turn this metadata into a canonical grant.
    if projection is None or generation!=1 or conn.autocommit or conn.info.transaction_status.name!='IDLE':return None
    with conn.transaction():
        if [x.val for x in conn.pgconn.info if x.keyword==b'sslmode']!=[b'verify-full']:return None
        ident=conn.execute("""SELECT session_user,current_user,
         coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false)""").fetchone()
        if ident!=('gm_hold_writer','gm_hold_writer',True):return None
        result=conn.execute('SELECT * FROM snapshot_v1.gm_actual_execution_lineage(%s,%s,%s,%s,%s)',
          (projection.tenant,projection.subject,projection.job,generation,scope)).fetchall()
        if len(result)!=1:return None
        row=result[0]
        if row[1]!=projection.source_sha or row[-4:]!=(False,)*4:return None
        return row

def missing_actual_authority(admin,t,s,root,check):
    # Actual existing same catalog after three independently ACCEPTED roles;
    # A14 is HELD/PLANNED, not a manufactured success.
    check('GM_execution_bridge_missing_fourth_no_projection',before_original_claim(admin,t,s,root),None)
    check('GM_execution_bridge_wrong_run_denied',before_original_claim(admin,t,s,root+'-wrong'),None)
    # Invoke the proposal's actual migration entry against this real but
    # incomplete catalog. It must refuse missing independent claim/phase authority.
    import psycopg
    with admin() as c:
        missing=c.execute("""SELECT to_regprocedure('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)') IS NULL OR to_regprocedure('gm_openai_claim_only_v1.approved(text)') IS NULL OR to_regprocedure('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)') IS NULL""").fetchone()[0]
        check('GM_execution_actual_catalog_missing_independent_prerequisites',missing,True)
        c.rollback()
        try:
            c.execute((pg.ROOT/'internal/db/gm_openai_actual_execution_lineage_v1.proposal.sql').read_text(),prepare=False)
        except psycopg.errors.RaiseException as exc:
            check('GM_execution_actual_install_refuses_missing_authority',exc.diag.message_primary,'GM actual execution lineage prerequisites absent')
            c.rollback()
        else:
            c.rollback()
            raise AssertionError('unexpected actual proposal installation')
        check('GM_execution_actual_install_rollback_no_function_or_policy',c.execute("""SELECT to_regprocedure('snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)') IS NULL,NOT EXISTS(SELECT FROM pg_policies WHERE policyname IN ('gm_execution_actual_receipts','gm_execution_actual_usage'))""").fetchone(),(True,True))
    with admin() as c:
        check('GM_execution_bridge_actual_fourth_and_GM_not_claimed',c.execute("""SELECT z.stage,j.state,j.generation
          FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j
          ON (z.tenant_id,z.subject,z.job_key)=(j.tenant_id,j.subject,j.request_key)
          WHERE (z.tenant_id,z.subject,z.request_key)=(%s,%s,%s) AND z.stage IN ('A14','GM') ORDER BY z.stage""",(t,s,root)).fetchall(),[('A14','PLANNED',0),('GM','PLANNED',0)])
        check('GM_execution_bridge_no_authority_or_usage_created',c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
          (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
          (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",(t,s,root)*5).fetchone(),(0,)*5)

def install():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    from openai_actual_upstream_custody_a14_held_hook import install as prior
    prior()
    path=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py')
    text=path.read_text()
    marker="        check('GM_exact_sources_before_A14_accepted_fail_closed',project(admin,t,s,root),None)"
    assert text.count(marker)==1
    path.write_text(text.replace(marker,marker+"\n        from gm_actual_execution_bridge_case import missing_actual_authority\n        missing_actual_authority(admin,t,s,root,check)",1))

if __name__=='__main__':install()
