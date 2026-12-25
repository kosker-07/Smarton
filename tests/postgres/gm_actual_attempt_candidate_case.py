"""Actual four ACCEPTED outputs, before any new GM claim authority.
Negative only; never synthesize original commitment, claim or provider rows.
"""
import os
from pathlib import Path
import psycopg
import w07_service_harness as pg
from gm_actual_same_catalog_sources import accepted_bytes

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')!='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')

def negative(admin,t,s,root,check):
    safety()
    check('GM_attempt_candidate_actual_four_available',accepted_bytes(admin,t,s,root) is not None,True)
    with admin() as c:
        def counts():
            return c.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",(t,s,root)*5).fetchone()
        before=counts()
        check('GM_attempt_candidate_no_existing_execution_authority',before,(0,)*5)
        check('GM_attempt_candidate_original_queue_not_claimed',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root)).fetchone(),('PLANNED',0))
        c.rollback()
        try:
            c.execute((pg.ROOT/'internal/db/gm_openai_actual_attempt_candidate_v1.proposal.sql').read_text(),prepare=False)
        except psycopg.errors.RaiseException as e:
            check('GM_attempt_candidate_actual_install_refuses_missing_claim',e.diag.message_primary,'GM attempt candidate requires original actual claim and four-source lineage')
            c.rollback()
        else:
            c.rollback()
            raise AssertionError('candidate installed without original actual claim')
        check('GM_attempt_candidate_no_partial_authority',c.execute("SELECT to_regprocedure('snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)') IS NULL").fetchone(),(True,))
        check('GM_attempt_candidate_denial_preserves_canonical_records',counts(),before)

def install():
    safety()
    from gm_actual_four_source_case import install as prior
    prior()
    p=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py')
    src=p.read_text()
    mark='        gm_after(admin,t,s,root,check)'
    assert src.count(mark)==1
    p.write_text(src.replace(mark,mark+'\n        from gm_actual_attempt_candidate_case import negative\n        negative(admin,t,s,root,check)',1))
if __name__=='__main__':install()
