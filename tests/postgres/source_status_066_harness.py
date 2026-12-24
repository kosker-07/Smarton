"""Actual PG16 proposal fixture; no network/provider calls."""
import os,sys,time,secrets,json
from pathlib import Path
from datetime import datetime,timezone,timedelta
from dataclasses import replace
root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root));sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker
from internal.contracts.service import Context
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.play_country_status_repository import PlayCountryStatusRepository
from internal.runtime.source_status import status
from source_status_066_browser import browser_test
from internal.connectors.apple_ads_live import AppleBinding,_request as apple_request
from internal.connectors.apple_postgres import AppleBindingApprover,AppleObservationStore,_args
from internal.connectors.read_broker import Grant
from internal.runtime.apple_customer_repository import CustomerAppleRepository
from internal.connectors.play_store_performance import *
from internal.runtime.play_country_repository import PlayCountryRepository

def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','source_status_066_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(root/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_066_'+r for r in CANONICAL});pg.ensure_roles_and_database()
    def db(r):return pg.connect(r,pg.ROLES[r],db=pg.DB)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def eq(name,x,y):
        if x!=y:raise AssertionError(name)
        checks.append(name)
    with admin() as c:eq('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:eq('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    pw={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:eq('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=pw)['current'],'019_profile')
    pg.ROLES.update(pw);pw='fixture_'+secrets.token_hex(24)
    with admin() as c:eq('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=pw)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=pw
    with admin() as c:
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for role in ('play_country_writer','play_country_approver','play_country_status_reader','apple_binding_approver','apple_observation_writer','apple_customer_reader'):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        before=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    with admin() as c:c.execute((root/'internal/db/061_play_country_receipt.proposal.sql').read_text(),prepare=False)
    with admin() as c:c.execute((root/'internal/db/063_play_customer_status.proposal.sql').read_text(),prepare=False)
    with admin() as c:c.execute((root/'internal/db/064_apple_live_receipt.proposal.sql').read_text(),prepare=False)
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
    def factory(role):return lambda:db(role)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    generations=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    ga4=CustomerGA4Repository(factory('ga4_customer_reader'),expected_database=pg.DB)
    play=PlayCountryStatusRepository(factory('play_country_status_reader'),expected_database=pg.DB)
    eq('play_status_role_ready',play.ready(),True)
    local=_digest(authority.issue(VerifiedIdentity('Lale','Okur',True)));foreign=_digest(authority.issue(VerifiedIdentity('Çam','Okur',True)))
    eq('approved_play_observation',play.latest(local).status,200)
    eq('foreign_play_hidden',play.latest(foreign).status,404)
    eq('bad_digest_denied',play.latest(b'x'*32).status,401)
    # The preexisting raw connector seed table cannot confer verified source status.
    with db('connector_seed') as c:
        pg.bind(c,'Lale');c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
        c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES('Lale','Okur','ga4_firebase','ga4acct','property:read:sessions',1,%s)",(now+3600,))
        c.execute("INSERT INTO snapshot_v1.connector_aggregate(tenant_id,source,account,metric,day,as_of,total) VALUES('Lale','ga4_firebase','ga4acct','sessions',%s,%s,42)",(day,now))
    eq('seed_not_observed',status(ga4,play,local).body['sources']['ga4']['state'],'NOT_VERIFIED')
    bnd=Binding(MarketingBinding('Lale',GOOGLE,'ga4acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',1,1),'Okur','fixture')
    with db('ga4_binding_approver') as c:
        pg.bind(c,'Lale');c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
        c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES('Lale','Okur','ga4acct',1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(bnd.inventory.fingerprint,))
    ctx=Context('Lale','Okur',True,True)
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB)
    writer=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB)
    g=broker._grant(ctx,'Lale','Okur',GOOGLE,'ga4acct')
    gy=(datetime.now(timezone.utc).date()-timedelta(days=1)).isoformat()
    obs=Observation(bnd.inventory.fingerprint,1,digest(_request(bnd,gy)),digest(b'synthetic-ga4'),gy,now,0)
    eq('actual_ga4_receipt',type(writer(ctx,bnd,g,obs)) is bytes,True)
    src=status(ga4,play,local).body['sources']
    eq('actual_shared_app_stream',src['ga4'],src['firebase']);eq('ga4_zero_observed',src['ga4']['state'],'OBSERVED')
    eq('play_current',src['google_play']['state'],'OBSERVED')
    eq('other_providers_unknown',{src[k]['state'] for k in ('app_store','apple_ads','meta')},{'NOT_VERIFIED'})
    eq('all_foreign_unknown',{x['state'] for x in status(ga4,play,foreign).body['sources'].values()},{'NOT_VERIFIED'})
    apple=CustomerAppleRepository(factory('apple_customer_reader'),expected_database=pg.DB)
    ap=AppleBindingApprover(factory('apple_binding_approver'),expected_database=pg.DB)
    aw=AppleObservationStore(factory('apple_observation_writer'),expected_database=pg.DB)
    eq('apple_restricted_roles_ready',(apple.ready(),ap.ready(),aw.ready()),(True,True,True))
    with db('connector_seed') as c:
        pg.bind(c,'Lale');c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
        c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES('Lale','Okur','apple_ads','appleacct','campaign_group:read:taps',1,%s)",(now+3600,))
        c.execute("INSERT INTO snapshot_v1.connector_aggregate(tenant_id,source,account,metric,day,as_of,total) VALUES('Lale','apple_ads','appleacct','taps',%s,%s,42)",(day,now))
    eq('apple_seed_not_observed',status(ga4,play,local,apple).body['sources']['apple_ads']['state'],'NOT_VERIFIED')
    ag=Grant('Lale','Okur','apple_ads','appleacct',frozenset({'campaign_group:read:taps'}),True,True,now+3600,1)
    ab=AppleBinding(MarketingBinding('Lale','apple_ads','appleacct','123','456','789',None,None,None,None,'UTC','USD',1,1),'Okur','fixture-ref','100')
    def apple_approve(b):
        eq('apple_exact_approval',ap.approve(ctx,b,ag,now+3600),True)
        eq('apple_bound_source',aw.authorize(ctx,b,ag),True)
    def apple_commit(b,marker):
        # Harness explicitly writes only a disposable normalized receipt, never a live provider call.
        ts=int(time.time());d=(datetime.fromtimestamp(ts,timezone.utc).date()-timedelta(days=1))
        req=digest(apple_request(b,d.isoformat()))
        receipt=aw._call(1,(*_args(ctx,b,ag),req,digest(b'fixture066-acl'),digest(marker),d,ts,0))[0][0]
        eq('apple_actual_fixture_receipt',type(receipt) is bytes and len(receipt)==32,True)
        eq('apple_current_zero',apple.latest(local).body['taps'],0)
        return ts
    apple_approve(ab);apple_commit(ab,b'fixture-066-first')
    eq('apple_status_exact',status(ga4,play,local,apple).body['sources']['apple_ads']['state'],'OBSERVED')
    eq('apple_foreign_no_read',apple.latest(foreign).status,404)
    ab2=replace(ab,inventory=replace(ab.inventory,generation=2))
    def rotate():
        apple_approve(ab2)
        eq('apple_old_binding_denied',aw.authorize(ctx,ab,ag),False)
        eq('apple_rotated_without_receipt',apple.latest(local).status,404)
    def recollect():apple_commit(ab2,b'fixture-066-second')
    def revoke():
        with db('apple_binding_approver') as c:eq('apple_actual_revoke',c.execute('SELECT snapshot_v1.apple_revoke_binding(%s,%s,%s,%s,%s,%s)',_args(ctx,ab2,ag)[:6]).fetchone(),(True,))
        eq('apple_revoked_source_denied',aw.authorize(ctx,ab2,ag),False)
        eq('apple_revoked_receipt_denied',apple.latest(local).status,404)
    browser_test(factory,pg.DB,authority,generations,ga4,play,apple,eq,rotate,recollect,revoke)
    grant(2);eq('generation_rotation_denies_old',current(),None);eq('rotation_status_denied',play.latest(local).status,404)
    a2=replace(a,generation=2);eq('new_exact_approval',approve(a2,g=2),True)
    with db('play_country_approver') as c:eq('revoke',c.execute('SELECT snapshot_v1.play_country_revoke(%s,%s,%s,%s)',(a.tenant,a.subject,a.account,2)).fetchone(),(True,))
    eq('revoked_denial',current(),None);eq('revoked_status_denied',play.latest(local).status,404);eq('old_receipt_denied',repo.append_if_current(a,r),None)
    print(json.dumps({'actual_pg16':True,'passed':len(checks),'failed':0,'checks':checks,'external_provider_calls':0,'synthetic_transport_calls':len(calls),'canonical_adopted':False}))
if __name__=='__main__':main()
