"""Fingerprint exact dormant A14 response table/policy layout in disposable PG16."""
from pathlib import Path
import os
from hashlib import sha256
import w07_service_harness as pg
def run(admin,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    sql=(Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a14_response_review.proposal.sql').read_text()
    part=sql[sql.index('CREATE TABLE snapshot_v1.manifest_stage_a14_response_observed'):sql.index('CREATE FUNCTION snapshot_v1.broker_observe_openai_a14_response')]
    with admin() as c:
        c.execute('SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;',prepare=False)
        c.execute(part,prepare=False)
        fingerprint=c.execute('SELECT snapshot_v1.stage_a14_response_catalog_fingerprint()').fetchone()[0]
        print('A14_RESPONSE_CATALOG='+fingerprint,flush=True)
        check('A14_response_dormant_probe_fingerprint',len(fingerprint),64)
        check('A14_response_dormant_no_observer_or_reviewer_role',c.execute("SELECT count(*) FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_a14_response_observed'::regclass,'snapshot_v1.manifest_stage_a14_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)").fetchone()[0],2)
        c.rollback()
def install():
    import openai_managed_a14_late_v9_claim_case as prior
    prior.install()
    p=Path(__file__).with_name('openai_managed_a14_late_v9_claim_case.py')
    s=p.read_text();mark='        return AttemptClaim(key,req.request_sha256,a.reservation_id,row[0][1])'
    assert s.count(mark)==1
    p.write_text(s.replace(mark,"        from openai_a14_response_catalog_probe import run as a14_response_probe\n        a14_response_probe(admin,check)\n"+mark,1))
if __name__=='__main__':install()
