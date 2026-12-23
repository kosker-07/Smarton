"""Insert run_final_review before actual 047 source revocations; no network."""
from internal.skills.role_execution import ExecutionKey
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.runtime.gm_final_review import GMFinalReview,verify_gm_content,pass_digest
from hashlib import sha256
def h(b):return sha256(b).hexdigest()
def run_final_review(shared,key,parent_sha,raw,private_read):
    if shared.get('release072'):
        from gm_final_review_launch_071_fixture import isolated_gm_review
    else:
        from role_container_gm_supervisor_059 import isolated_gm_review
    db,factory,admin,expect,tenant,subject,queue=(shared[k] for k in ('db','factory','admin','expect','tenant','subject','queue'))
    # Separate final-review identity, fixture-only setup. This role is dedicated
    # to metadata proof/final acceptance; evidence & A15 actors remain distinct.
    from psycopg import sql
    import secrets
    import w07_service_harness as pg
    role='gm_final_review_writer'
    if not shared.get("release065"):
        pg.ROLES[role]='fixture_'+secrets.token_hex(24)
        with admin() as c:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
            c.execute((pg.ROOT/'internal/db/051_gm_final_review.proposal.sql').read_text(),prepare=False)
            for role_name in ('gm_final_status_reader','gm_final_source_reader'):
                pg.ROLES[role_name]='fixture_'+secrets.token_hex(24)
                c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role_name),sql.Literal(pg.ROLES[role_name])))
                c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role_name)))
            c.execute((pg.ROOT/'internal/db/054_gm_final_customer_status.proposal.sql').read_text(),prepare=False)
            c.execute((pg.ROOT/'internal/db/059_gm_review_source_role.proposal.sql').read_text(),prepare=False)
            expect('051_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
    elif shared.get('release072'):
        from full_chain_072_fixture import check_exact_fixture_072
        check_exact_fixture_072(admin,expect,shared['ledger'],'before_independent_GM')
    elif shared.get("release068"):
        from full_chain_068_fixture import check_exact_fixture_068
        check_exact_fixture_068(admin,expect,shared["ledger"],"before_independent_GM")
    else:
        from full_chain_065_ledger import check_exact_fixture_065
        check_exact_fixture_065(admin,expect,shared["ledger"],"before_independent_GM")
    evidence_actor='gm-final-evidence';reviewer='gm-final-a15'
    with db('snapshot_seed') as c:
        pg.bind(c,tenant)
        c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,%s,'artifact_evidence',true),(%s,%s,'artifact_reviewer_A15',true)",(tenant,evidence_actor,tenant,reviewer))
    api=GMFinalReview(factory(role),expected_database=pg.DB)
    expect('051_self_review_denied',api.sources(key,parent_sha,key.worker_actor),[])
    expect('051_owner_cannot_review',api.sources(key,parent_sha,subject),[])
    expect('051_foreign_tenant_denied',api.sources(ExecutionKey('Çam',subject,key.job_id,key.worker_actor,key.lease_generation),parent_sha,evidence_actor),[])
    expect('051_wrong_parent_digest_denied',api.sources(key,h(b'wrong'),evidence_actor),[])
    rows=api.sources(key,parent_sha,evidence_actor)
    expect('051_six_current_source_rows',len(rows),6)
    for label,test in (('draft_tamper',lambda:verify_gm_content(key,raw+b' ',parent_sha,rows,private_read,evidence_actor)),
                       ('source_byte_tamper',lambda:verify_gm_content(key,raw,parent_sha,rows,lambda *_:b'altered',evidence_actor)),
                       ('missing_source',lambda:verify_gm_content(key,raw,parent_sha,rows[:-1],private_read,evidence_actor))):
        try:test()
        except Exception:expect('051_'+label+'_denied',True,True)
        else:raise AssertionError(label)
    check=verify_gm_content(key,raw,parent_sha,rows,private_read,evidence_actor)
    expect('051_exact_content_verified',check.parent_sha,parent_sha)
    expect('051_no_receipts_no_accept',api.accept(key,parent_sha,reviewer),False)
    # Generic reviewer path must fail closed for this production-shaped GM.
    # Queue adapter wraps raw PostgreSQL exceptions, so assert the exact
    # trigger SQLSTATE in the authentic queue_reviewer DB session as well.
    with db('queue_reviewer') as c:
        pg.bind(c,tenant)
        try:
            c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',revision=revision+1,reviewer=%s WHERE tenant_id=%s AND subject=%s AND request_key=%s AND state='REVIEW_PENDING'",(reviewer,tenant,subject,key.job_id))
        except Exception as exc:expect('051_generic_bypass_denied',getattr(exc,'sqlstate',None),'42501');c.rollback()
        else:raise AssertionError('generic queue acceptance bypass not denied')
    # Disposable admin expires the bundle without altering source data then restores
    # its previous exact fields to verify positive acceptance. Never do this live.
    with admin() as c:
        old=c.execute("SELECT approved_at,expires_at FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,key.job_id)).fetchone()
        c.execute("UPDATE snapshot_v1.gm_evidence_bundle SET approved_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,key.job_id))
    expect('051_expired_bundle_denies_sources',api.sources(key,parent_sha,evidence_actor),[])
    expect('051_expired_bundle_denies_final',api.accept(key,parent_sha,reviewer),False)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.gm_evidence_bundle SET approved_at=%s,expires_at=%s WHERE tenant_id=%s AND subject=%s AND job_id=%s",(*old,tenant,subject,key.job_id))
    expect('051_restored_fixture_source_count',len(api.sources(key,parent_sha,evidence_actor)),6)
    arts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
    ev=ArtifactActor(tenant,evidence_actor,'EVIDENCE',True);rv=ArtifactActor(tenant,reviewer,'A15',True)
    j=ArtifactJob(subject,key.job_id,key.lease_generation)
    target=arts.read(rv,j,'draft-'+parent_sha,review_target=True)
    expect('051_exact_parent_receipt',target.digest if target else None,parent_sha)
    source_items=[]
    for kind,ident,digest,job,generation,producer,content,base in rows:
        if job is not None:
            k=ExecutionKey(tenant,subject,job,producer,generation)
            source_items.append((k,digest,private_read(k,digest)))
    expect('059_four_exact_private_inputs',len(source_items),4)
    def handoff_sink(descriptor):
        import json
        expected={'process':'GM_CUSTOMER_DRAFT_PROJECTOR','tenant':key.tenant,'subject':key.subject,'producer':key.worker_actor,'reviewer':reviewer,'database':pg.DB,'job':key.job_id,'generation':key.lease_generation,'draftSHA256':parent_sha,'sourceManifestSHA256':'5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270','expiresAt':descriptor['expiresAt']}
        expect('072_actual_handoff_exact_key',descriptor,expected)
        if '071_projection_handoff' in shared:raise AssertionError('duplicate fixture handoff')
        shared['071_projection_handoff']=dict(descriptor)
        shared['071_projection_handoff_sha256']=sha256(json.dumps(descriptor,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
    def isolated(phase,target=None,current=None):
        extra={'handoff_sink':handoff_sink} if shared.get('release072') and phase=='accept' else {}
        return isolated_gm_review(phase,key=key,parent=parent_sha,evidence=evidence_actor,reviewer=reviewer,
            proof=check.proof_sha,verdict=pass_digest(check,reviewer),raw=raw,source_items=source_items,expect=expect,target=target,current=current,**extra)
    with db('gm_final_source_reader') as c:
        expect('059_source_reader_accept_denied',c.execute("SELECT has_function_privilege(current_user,'snapshot_v1.accept_gm_final(text,text,text,bigint,text,text)','EXECUTE')").fetchone(),(False,))
    proof_id='gm-final-proof-'+parent_sha[:24]
    expect('051_actual_independent_test_receipt',isolated("evidence",target=target),'registered')
    proof=arts.read(rv,j,proof_id)
    expect('051_no_verdict_no_accept',api.accept(key,parent_sha,reviewer),False)
    expect('051_actual_independent_pass_receipt',isolated("review"),'registered')
    expect('051_actor_other_than_evidence_reviewer',reviewer!=evidence_actor,True)
    expect('051_atomic_exact_final_accept',isolated('accept'),True)
    expect('059_isolated_accepted_current',isolated('current',current=True),True)
    expect('051_is_current_independent_accepted',api.accepted_current(key,parent_sha,reviewer),True)
    expect('051_no_repeat_accept',api.accept(key,parent_sha,reviewer),False)
    with admin() as c:
        expect('051_exact_final_queue',c.execute("SELECT state,reviewer,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(tenant,subject,key.job_id)).fetchone(),('ACCEPTED',reviewer,parent_sha))
        expect('051_one_GM_dispatch_still',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,key.job_id)).fetchone(),(1,))
    return api,reviewer,isolated
