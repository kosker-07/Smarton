"""Actual PG16 proposal fixture; no network/provider calls."""
import os,sys,time,secrets,json
from pathlib import Path
from datetime import datetime,timezone,timedelta
from dataclasses import replace
root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root));sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql
from internal.db.migration_authority import migrate
from internal.connectors.play_store_performance import *
from internal.runtime.play_country_repository import PlayCountryRepository

def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','play_country_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(root/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_061_'+r for r in CANONICAL});pg.ensure_roles_and_database()
    def db(r):return pg.connect(r,pg.ROLES[r],db=pg.DB)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def eq(name,x,y):
        if x!=y:raise AssertionError(name)
        checks.append(name)
    with admin() as c:eq('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:eq('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    with admin() as c:
        for role in ('play_country_writer','play_country_approver'):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        before=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    with admin() as c:c.execute((root/'internal/db/061_play_country_receipt.proposal.sql').read_text(),prepare=False)
    with admin() as c:eq('proposal_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),before)
    now=int(time.time());day=(datetime.now(timezone.utc).date()-timedelta(days=3)).isoformat()
    a=ApprovedReport('Lale','Okur','acct',1,'pubsite_prod_rev_123','com.example.app','TR',day,'fixture',now+600,b'a'*32,b'b'*32)
    repo=PlayCountryRepository(lambda:db('play_country_writer'),pg.DB)
    def grant(g):
        with db('connector_seed') as c:
            pg.bind(c,a.tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(a.subject,))
            c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'google_play_console',%s,'app:read:storeListingAcquisitions',%s,%s)",(a.tenant,a.subject,a.account,g,now+3600))
    def approve(a,g=1,adult=True,single=True,h=None):
        with db('play_country_approver') as c:return c.execute('SELECT snapshot_v1.play_country_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s)',(a.tenant,a.subject,a.account,a.generation,g,a.bucket,a.package,a.country,a.day,a.credential_ref,a.expires_at,a.adult_only_attestation_sha,a.single_app_access_attestation_sha,h or a.fingerprint,adult,single)).fetchone()[0]
    def current():return repo.current(a.tenant,a.subject,a.account)
    eq('no_grant',current(),None);eq('no_grant_approval',approve(a),False);grant(1)
    eq('base_grant_no_extra_approval',current(),None)
    eq('adult_required',approve(a,adult=False),False);eq('app_only_required',approve(a,single=False),False)
    eq('wrong_fingerprint',approve(a,h=b'x'*32),False);eq('actual_approval',approve(a),True)
    eq('current_exact',current(),a);eq('foreign_denied',repo.current('Çam','Okur','acct'),None)
    raw=(','.join(HEADER)+'\n'+f'{day},com.example.app,TR,25,100,0.25\n').encode('utf-16')
    token=ScopedToken('x'*32,SCOPE,now+300,a.credential_ref)
    calls=[]
    client=PlayReportClient(lambda ref:token,enabled=True,transport=lambda path,key:calls.append(path) or raw)
    r=client.collect(a,current);eq('actual_scoped_fixture_transport',len(calls),1)
    eq('fixture_production_persistence_denied',PlayCollectionService(client,repo,enabled=True).collect(a.tenant,a.subject,a.account),None)
    # Harness alone explicitly persists normalized synthetic receipt through exact role.
    eq('tampered_request_denied',repo.append_if_current(a,replace(r,request_sha=b'z'*32)),None)
    eq('actual_typed_receipt',repo.append_if_current(a,r),r.receipt_sha)
    eq('duplicate_denied',repo.append_if_current(a,r),None)
    with admin() as c:
        stored=c.execute('SELECT country,acquisitions,visitors,receipt_sha FROM snapshot_v1.play_country_receipt').fetchall()
        eq('sanitized_only',stored,[('TR',25,100,r.receipt_sha)])
    for role in ('play_country_approver','play_country_writer'):
        with db(role) as c:eq('raw_table_denied_'+role,c.execute("SELECT has_table_privilege(current_user,'snapshot_v1.play_country_receipt','SELECT,INSERT,UPDATE')").fetchone(),(False,))
    grant(2);eq('generation_rotation_denies_old',current(),None)
    a2=replace(a,generation=2);eq('new_exact_approval',approve(a2,g=2),True)
    with db('play_country_approver') as c:eq('revoke',c.execute('SELECT snapshot_v1.play_country_revoke(%s,%s,%s,%s)',(a.tenant,a.subject,a.account,2)).fetchone(),(True,))
    eq('revoked_denial',current(),None);eq('old_receipt_denied',repo.append_if_current(a,r),None)
    print(json.dumps({'actual_pg16':True,'passed':len(checks),'failed':0,'checks':checks,'external_provider_calls':0,'synthetic_transport_calls':len(calls),'canonical_adopted':False}))
if __name__=='__main__':main()
