"""Disposable PG harness entry only; provide admin and authenticated TLS role factories.
No migrations applied, credentials read, provider invoked, or network outside caller's disposable PG.
"""
import hashlib, json, os
from pathlib import Path
from datetime import datetime,timezone,timedelta
from psycopg import errors
ROLES=('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader')
TABLES=('seo_aso_membership_epoch','seo_aso_source_revision','seo_aso_source_snapshot','seo_aso_source_revocation','seo_aso_review_attempt_pin')
PREFIX='snapshot_v1.seo_aso_'
h=lambda s:hashlib.sha256(s).hexdigest()
def run_checks(admin,tls,expect,*,ca):
    # Same isolation convention as reviewed CR18, plus dedicated database name.
    wanted=('127.0.0.1',55432,'smarton_seo_aso_review_fixture')
    ca=Path(ca).resolve()
    if os.environ.get('SMARTON_SEO_ASO_DISPOSABLE_ONLY')!='yes' or not ca.is_file() or os.environ.get('SMARTON_SEO_ASO_TEST_CA')!=str(ca):raise ValueError('fixture only')
    def guard(c,actor,*,tls_required=False):
        if (c.info.host,c.info.port,c.info.dbname)!=(wanted) or c.info.user!=actor or c.autocommit:raise ValueError('fixture connection mismatch')
        params=c.info.get_parameters()
        if tls_required and (c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()!=(True,) or params.get('sslmode')!='verify-full' or Path(params.get('sslrootcert','')).resolve()!=ca):raise ValueError('fixture TLS mismatch')
        row=c.execute("SELECT current_database(),session_user,current_user,current_setting('server_version_num')::int/10000").fetchone()
        if row!=(wanted[2],actor,actor,16):raise ValueError('fixture server mismatch')
    # All connection checks happen before any fixture writes.
    with admin() as c:guard(c,'smarton_ci')
    for actor in ROLES:
        with tls(actor) as c:guard(c,actor,tls_required=True)
    tenant,subject,role='seo-aso-review-fixture','fixture-subject','A07'
    with admin() as c:
        guard(c,'smarton_ci')
        expect('disposable_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(tenant,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',true)",(tenant,subject))
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for actor in ROLES:
            expect('schema_usage_only_'+actor,c.execute("SELECT has_schema_privilege(%s,'snapshot_v1','USAGE'),has_schema_privilege(%s,'snapshot_v1','CREATE')",(actor,actor)).fetchone(),(True,False))
        for table in TABLES:
            q='snapshot_v1.'+table
            expect('force_'+table,c.execute('SELECT relrowsecurity,relforcerowsecurity,pg_get_userbyid(relowner) FROM pg_class WHERE oid=%s::regclass',(q,)).fetchone(),(True,True,'snapshot_owner'))
            for actor in ROLES:
                expect('direct_'+actor+'_'+table,c.execute("SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),has_any_column_privilege(%s,%s,'SELECT,INSERT,UPDATE,REFERENCES')",(actor,q,actor,q)).fetchone(),(False,False))
    def call(actor,name,args,scope=(tenant,subject)):
        with tls(actor) as c:
            guard(c,actor,tls_required=True)
            for key,value in zip(('smarton.tenant','smarton.seo_aso_subject'),scope):c.execute('SELECT set_config(%s,%s,true)',(key,value))
            placeholders=['%s']*len(args)
            if name=='approve_revision':placeholders[-1]='%s::timestamptz'
            return c.execute('SELECT '+PREFIX+name+'('+','.join(placeholders)+')',args).fetchone()[0]
    approver,importer,reader=ROLES
    kind='public_marketing_page_snapshot';source='fixture-page';origin=h(b'origin');body=b'{"schema":1,"locale":"en","captured_date":"2026-01-01","title_present":false,"description_present":false,"crawl_status":"allowed","index_status":"indexed"}'
    d=h(body);approval=h(b'approval');desc=[[kind,source,origin,1,d]]
    with admin() as c:descriptor_sha=c.execute("SELECT encode(sha256(convert_to((%s::jsonb)::text,'UTF8')),'hex')",(json.dumps(desc),)).fetchone()[0]
    expiry=datetime.now(timezone.utc)+timedelta(minutes=20)
    approve=lambda rev,until=expiry:call(approver,'approve_revision',(tenant,subject,role,rev,approval,descriptor_sha,until))
    append=lambda rev,content:call(importer,'append_source',(tenant,subject,role,rev,kind,source,origin,1,content,h(content)))
    current=lambda rev:call(reader,'review_current',(tenant,subject,role,rev))
    expect('infinity_rejected',approve(1,'infinity'),False)
    expect('negative_infinity_rejected',approve(1,'-infinity'),False)
    expect('expired_rejected',approve(1,datetime.now(timezone.utc)-timedelta(seconds=1)),False)
    with admin() as c:c.execute('UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s',(tenant,subject))
    expect('inactive_subject_approval_denied',approve(1),False)
    with admin() as c:c.execute('UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s',(tenant,subject))
    expect('initial_approved',approve(1),True);expect('missing_snapshot_none',current(1),None)
    expect('wrong_approved_content_insert_review_denied',append(1,b'{}'),True);expect('wrong_content_digest_no_source_set',current(1),None)
    expect('immutable_wrong_source_cannot_replace',append(1,body),False)
    expect('new_approved_revision',approve(2),True);expect('valid_source',append(2,body),True)
    source_sha=current(2);expect('source_set_digest_present',isinstance(source_sha,str) and len(source_sha)==64,True)
    expect('wrong_scope_none',call(reader,'review_current',(tenant,subject,role,2),scope=('other-tenant',subject)),None)
    pin=(tenant,subject,role,2,'fixture-job','fixture-worker',1,'fixture-scope',1,h(b'job'),h(b'request'),source_sha)
    expect('bind_exact_review_pin',call(reader,'pin_review_attempt',pin),True)
    expect('no_duplicate_pin',call(reader,'pin_review_attempt',pin),False)
    expect('oversize_job_denied',call(reader,'pin_review_attempt',(*pin[:4],'x'*97,*pin[5:])),False)
    expect('pin_exact_current',call(reader,'review_pin_current',pin),True)
    expect('wrong_request_hash_denied',call(reader,'review_pin_current',(*pin[:-2],h(b'wrong'),source_sha)),False)
    expect('revoke_exact_revision',call(approver,'revoke_revision',(tenant,subject,role,2,h(b'revoke'))),True)
    expect('revoked_digest_denied',current(2),None);expect('revoked_pin_denied',call(reader,'review_pin_current',pin),False)
    expect('old_revision_no_revival',current(1),None)
    expect('sequential_revision_required',approve(4),False)
    expect('new_scope_revision',approve(3),True);expect('new_scope_source',append(3,body),True)
    sha3=current(3);expect('new_scope_current',isinstance(sha3,str),True)
    pin3=(tenant,subject,role,3,'fixture-job-2','fixture-worker',1,'fixture-scope',1,h(b'job2'),h(b'request2'),sha3)
    expect('new_scope_pin',call(reader,'pin_review_attempt',pin3),True)
    with admin() as c:c.execute('UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s',(tenant,subject))
    expect('revoked_membership_denies_current',current(3),None)
    expect('revoked_membership_denies_pin',call(reader,'review_pin_current',pin3),False)
    expect('revoked_membership_denies_append',append(3,body),False)
    # Reactivation must never revive previously approved source or review pin.
    with admin() as c:c.execute('UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s',(tenant,subject))
    expect('reactivated_member_old_digest_denied',current(3),None)
    expect('reactivated_member_old_pin_denied',call(reader,'review_pin_current',pin3),False)
    expect('reactivated_member_old_append_denied',append(3,body),False)
    expect('reactivated_member_old_revision_reapproval_denied',approve(3),False)
    with admin() as c:soon=c.execute("SELECT clock_timestamp()+interval '2 seconds'").fetchone()[0]
    expect('short_revision_approved',approve(4,soon),True)
    expect('short_revision_source',append(4,body),True)
    with admin() as c:c.execute('SELECT pg_sleep(2.1)')
    expect('elapsed_revision_denied',current(4),None)
    expect('elapsed_revision_append_denied',append(4,body),False)
    # A08 uses a separate role revision and exact three typed source descriptors.
    a08='A08'; rows=(
      ('public_apple_google_listing_snapshot','fixture-listing',b'{"schema":1,"locale":"en","captured_date":"2026-01-01","apple_title_present":false,"google_title_present":true}'),
      ('authorized_app_store_aggregate','fixture-aggregate',b'{"schema":1,"locale":"en","period_start":"2025-12-01","period_end":"2025-12-31","product_views":100,"installs":5}'),
      ('approved_product_facts','fixture-product-facts',b'{"schema":1,"approved_locale":"en","metadata_draft_permitted":true}'))
    desc8=sorted([[k,i,origin,1,h(b)] for k,i,b in rows],key=lambda x:x[0])
    with admin() as c:descriptor8=c.execute("SELECT encode(sha256(convert_to((%s::jsonb)::text,'UTF8')),'hex')",(json.dumps(desc8),)).fetchone()[0]
    expect('a08_approved',call(approver,'approve_revision',(tenant,subject,a08,1,approval,descriptor8,expiry)),True)
    expect('a08_missing_all_denied',call(reader,'review_current',(tenant,subject,a08,1)),None)
    expect('a08_wrong_role_kind_rejected',call(importer,'append_source',(tenant,subject,a08,1,kind,source,origin,1,body,d)),False)
    for index,(k,i,b) in enumerate(rows):
        expect('a08_source_'+k,call(importer,'append_source',(tenant,subject,a08,1,k,i,origin,1,b,h(b))),True)
        if index<2:expect('a08_missing_kind_'+str(index),call(reader,'review_current',(tenant,subject,a08,1)),None)
    sha8=call(reader,'review_current',(tenant,subject,a08,1));expect('a08_all_three_current',isinstance(sha8,str) and len(sha8)==64,True)
    pin8=(tenant,subject,a08,1,'fixture-job-a08','fixture-worker',1,'fixture-scope',1,h(b'job8'),h(b'request8'),sha8)
    expect('a08_pin_exact',call(reader,'pin_review_attempt',pin8),True)
    expect('a08_pin_current',call(reader,'review_pin_current',pin8),True)
    expect('a08_cross_role_pin_denied',call(reader,'review_pin_current',(*pin8[:2],'A07',*pin8[3:])),False)
    expect('a08_wrong_role_source_set_denied',call(reader,'pin_review_attempt',(*pin8[:-1],source_sha)),False)
    # A08 role removed/re-added with active still true, then fresh approval succeeds.
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET member_role='viewer' WHERE tenant_id=%s AND subject=%s",(tenant,subject))
    expect('epoch_noop_preserves_pin',call(reader,'review_pin_current',pin8),True)
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'fixture-other','viewer',true)",(tenant,))
        c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject='fixture-other'",(tenant,))
    expect('epoch_other_subject_preserves_pin',call(reader,'review_pin_current',pin8),True)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(tenant,subject))
        c.rollback()
    expect('epoch_rollback_preserves_pin',call(reader,'review_pin_current',pin8),True)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET member_role='artifact_producer_A13' WHERE tenant_id=%s AND subject=%s",(tenant,subject))
    expect('role_transition_digest_denied',call(reader,'review_current',(tenant,subject,a08,1)),None)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET member_role='viewer' WHERE tenant_id=%s AND subject=%s",(tenant,subject))
    expect('viewer_restored_old_digest_denied',call(reader,'review_current',(tenant,subject,a08,1)),None)
    expect('viewer_restored_old_pin_denied',call(reader,'review_pin_current',pin8),False)
    expect('viewer_restored_old_revision_reapproval_denied',call(approver,'approve_revision',(tenant,subject,a08,1,approval,descriptor8,expiry)),False)
    expect('viewer_restored_new_revision_approved',call(approver,'approve_revision',(tenant,subject,a08,2,approval,descriptor8,expiry)),True)
    for k,i,b in rows:
        expect('new_epoch_a08_source_'+k,call(importer,'append_source',(tenant,subject,a08,2,k,i,origin,1,b,h(b))),True)
    sha8b=call(reader,'review_current',(tenant,subject,a08,2))
    expect('new_epoch_source_digest_distinct',isinstance(sha8b,str) and sha8b!=sha8,True)
    pin8b=(tenant,subject,a08,2,'fixture-job-a08-new','fixture-worker',1,'fixture-scope',2,h(b'job8b'),h(b'request8b'),sha8b)
    expect('new_epoch_pin_approved',call(reader,'pin_review_attempt',pin8b),True)
    expect('new_epoch_pin_current',call(reader,'review_pin_current',pin8b),True)
    for actor in ROLES:
        try:
            with tls(actor) as c:c.execute('SELECT count(*) FROM snapshot_v1.seo_aso_source_snapshot')
        except errors.InsufficientPrivilege:expect('actual_direct_denied_'+actor,True,True)
        else:raise AssertionError('direct table access')
    with admin() as c:expect('canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
