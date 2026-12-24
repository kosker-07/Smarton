"""Populate 046 using the same real A13 GA4 scope and six synthetic wire calls."""
import json,secrets,time
from datetime import datetime,timedelta
from psycopg import sql
import w07_service_harness as pg
from internal.connectors.ga4_extended import ReportClient,AdultReportGrant,CATALOG,METRICS,digest
from internal.connectors.ga4_live import Binding,ScopedToken,SCOPE
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding
from internal.connectors.postgres import PostgresReadBroker
from internal.runtime.ga4_extended_customer_repository import CustomerGA4ExtendedRepository

def populate(shared):
    db,admin,factory,expect,tenant,subject,ctx,d=map(shared.__getitem__,('db','admin','factory','expect','tenant','subject','ctx','d'))
    roles=('ga4_report_approver','ga4_report_writer','ga4_report_reader')
    with admin() as c:
        for role in roles:
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute((pg.ROOT/'internal/db/046_ga4_extended_reports.proposal.sql').read_text(),prepare=False)
        expect('053_ga4_extension_does_not_adopt_canonical',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
    # Identical inventory from accepted A13 fixture. No second account or grant.
    account='acct-a13-fixture';bnd=Binding(MarketingBinding(tenant,GOOGLE,account,'111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',1,1),subject,'fixture')
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB)
    base=broker._grant(ctx,tenant,subject,GOOGLE,account);now=int(time.time());calls=[]
    def current(kind):
        with db('ga4_report_writer') as c:r=c.execute('SELECT * FROM snapshot_v1.ga4_ext_authority(%s,%s,%s,%s)',(tenant,subject,account,kind)).fetchone()
        return AdultReportGrant(tenant,subject,account,r[0],r[1],r[2],kind,r[3],r[4],r[5]) if r else None
    expect('053_existing_A13_scope_no_implicit_extra',current('overview'),None)
    def wire(path,raw,token):
        q=json.loads(raw);calls.append(q);dims=q.get('dimensions',[]);a=datetime.fromisoformat(q['dateRanges'][0]['startDate']).date()
        labels=[None] if len(dims)==1 else ['Direct','Organic Search'] if dims[1]['name']=='sessionDefaultChannelGroup' else [(a+timedelta(days=i)).strftime('%Y%m%d') for i in range(7)]
        row={'metricValues':[{'value':v} for v in ('25','22','21','4.125')]};stream=q['dimensionFilter']['andGroup']['expressions'][0]['filter']['stringFilter']['value'];rows=[dict(row,dimensionValues=[{'value':x} for x in (stream,label) if x]) for label in labels]
        return json.dumps({'kind':'analyticsData#runReport','dimensionHeaders':dims,'metricHeaders':[{'name':m,'type':'TYPE_FLOAT' if m=='keyEvents' else 'TYPE_INTEGER'} for m in METRICS],'rows':rows,'rowCount':len(rows),'metadata':{'timeZone':'UTC','currencyCode':'EUR'}}).encode()
    client=ReportClient(lambda _:ScopedToken('x'*24,SCOPE,now+600,'fixture'),enabled=True,transport=wire,clock=lambda:now)
    reader=CustomerGA4ExtendedRepository(factory('ga4_report_reader'),expected_database=pg.DB)
    expect('053_same_source_extended_reader_ready',reader.ready(),True)
    for kind in CATALOG:
        with db('ga4_report_approver') as c:
            expect('053_actual_separate_adult_attestation_'+kind,c.execute('SELECT snapshot_v1.ga4_ext_approve(%s,%s,%s,%s,1,1,1,%s,%s,%s,true)',(tenant,subject,account,kind,bnd.inventory.fingerprint,b'a'*32,now+600)).fetchone(),(True,))
        ext=current(kind);r=client.read(ctx,bnd,base,ext,kind,lambda:current(kind))
        with db('ga4_report_writer') as c:
            receipt=c.execute('SELECT snapshot_v1.ga4_ext_append(%s,%s,%s,%s,1,%s,%s::date,%s,%s,%s,%s)',(tenant,subject,account,kind,r.observed,r.end,list(r.request_sha),list(r.response_sha),r.payload,r.payload_sha)).fetchone()[0]
        expect('053_fixture_exact_report_receipt_'+kind,type(receipt),bytes);expect('053_source_current_report_'+kind,reader.latest(d,kind).body['receiptSha'],receipt.hex())
    expect('053_six_synthetic_ga4_requests',len(calls),6)
    return reader
