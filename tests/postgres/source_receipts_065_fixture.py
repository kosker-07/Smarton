"""Exact existing trusted writer APIs with disposable synthetic data only."""
import time
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from internal.connectors.play_store_performance import ApprovedReport,HEADER,ScopedToken,SCOPE,PlayReportClient
from internal.runtime.play_country_repository import PlayCountryRepository
from internal.connectors.apple_ads_live import AppleBinding,_request
from internal.connectors.apple_postgres import AppleBindingApprover,AppleObservationStore,_args
from internal.connectors.marketing_reports import MarketingBinding
from internal.connectors.read_broker import Grant
from internal.contracts.service import Context
from internal.runtime.play_country_status_repository import PlayCountryStatusRepository
from internal.runtime.apple_customer_repository import CustomerAppleRepository
from internal.runtime.source_status import status
import w07_service_harness as pg

def seed_receipts(db,factory,digest,expect):
    now=int(time.time());expiry=now+3600
    day=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=3)).isoformat()
    a=ApprovedReport('Lale','Okur','fixture065play',1,'pubsite_prod_rev_123','com.example.app','TR',day,'fixture',now+600,b'a'*32,b'b'*32)
    def grant(source,account,scope):
        with db('connector_seed') as c:
            pg.bind(c,'Lale');c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
            c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES('Lale','Okur',%s,%s,%s,1,%s)",(source,account,scope,expiry))
    grant('google_play_console',a.account,'app:read:storeListingAcquisitions')
    with db('play_country_approver') as c:
        expect('065_play_exact_approval',c.execute('SELECT snapshot_v1.play_country_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s)',(a.tenant,a.subject,a.account,1,1,a.bucket,a.package,a.country,a.day,a.credential_ref,a.expires_at,a.adult_only_attestation_sha,a.single_app_access_attestation_sha,a.fingerprint,True,True)).fetchone(),(True,))
    play=PlayCountryRepository(factory('play_country_writer'),pg.DB)
    raw=(','.join(HEADER)+'\n'+f'{day},com.example.app,TR,25,100,0.25\n').encode('utf-16')
    fixture=PlayReportClient(lambda _:ScopedToken('x'*32,SCOPE,now+300,a.credential_ref),enabled=True,transport=lambda *_:raw)
    r=fixture.collect(a,lambda:play.current(a.tenant,a.subject,a.account))
    expect('065_play_exact_receipt',play.append_if_current(a,r),r.receipt_sha)
    ctx=Context('Lale','Okur',True);apple_account='fixture065apple'
    grant('apple_ads',apple_account,'campaign_group:read:taps')
    g=Grant('Lale','Okur','apple_ads',apple_account,frozenset({'campaign_group:read:taps'}),True,True,expiry,1)
    b=AppleBinding(MarketingBinding('Lale','apple_ads',apple_account,'123','456','789',None,None,None,None,'UTC','USD',1,1),'Okur','fixture-ref','100')
    approver=AppleBindingApprover(factory('apple_binding_approver'),expected_database=pg.DB)
    writer=AppleObservationStore(factory('apple_observation_writer'),expected_database=pg.DB)
    expect('065_apple_exact_approval',approver.approve(ctx,b,g,expiry),True)
    expect('065_apple_source_authorized',writer.authorize(ctx,b,g),True)
    day=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1))
    req=sha256(_request(b,day.isoformat())).digest()
    args=_args(ctx,b,g)
    receipt=writer._call(1,(*args,req,sha256(b'fixture065acl').digest(),sha256(b'fixture065report').digest(),day,now,0))[0][0]
    expect('065_apple_actual_fixture_receipt',type(receipt) is bytes and len(receipt)==32,True)
    apple=CustomerAppleRepository(factory('apple_customer_reader'),expected_database=pg.DB)
    pr=PlayCountryStatusRepository(factory('play_country_status_reader'),expected_database=pg.DB)
    expect('065_apple_reader_actual_zero',apple.latest(digest).body,{'source':'apple_ads','metric':'taps','quality':'observed_not_final','day':day.isoformat(),'asOf':now,'taps':0})
    expect('065_play_status_only',pr.latest(digest).body,{'state':'OBSERVED','asOf':r.observed_at})
    expected={k:{'state':'NOT_VERIFIED','asOf':None} for k in ('ga4','firebase','google_play','app_store','apple_ads','meta')}
    expected['google_play']={'state':'OBSERVED','asOf':r.observed_at};expected['apple_ads']={'state':'OBSERVED','asOf':now}
    actual=status(None,pr,digest,apple)
    expect('065_status_only_exact',actual.body,{'sources':expected,'readOnly':True,'providerRequestMade':False})
    expect('065_wrong_session_denied',status(None,pr,b'x'*32,apple).status,401)
    return expected
