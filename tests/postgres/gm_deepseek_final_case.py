"""Installs the final review chain and its provider-aware source proof; no network.
Then the same 051 review and 067 browser checks run for OpenAI and DeepSeek drafts."""
import secrets
import w07_service_harness as pg
from psycopg import sql
from internal.runtime.gm_final_review import GMFinalReview
def read(name):return (pg.ROOT/'internal/db'/name).read_text()
def install(shared,key,parent,case):
    factory,admin,expect,tenant,subject=(shared[k] for k in ('factory','admin','expect','tenant','subject'))
    import customer_run_case
    if customer_run_case.ON:
        # Installed before the first job of this run.
        with admin() as c:c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'gm-final-probe','artifact_evidence',true)",(tenant,));c.commit()
        expect('final_sources_of_the_run',len(GMFinalReview(factory('gm_final_review_writer'),expected_database=pg.DB).sources(key,parent,'gm-final-probe')),6);shared['final_installed']=True;return
    with admin() as c:
        for role in ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader'):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):c.execute('ALTER ROLE gm_customer_draft_writer SET '+name+'=0')
        c.commit();addon=read('gm_deepseek_final_review_v1.proposal.sql')
        def refused(name):
            try:c.execute(addon,prepare=False)
            except Exception as exc:expect('final_addon_'+name+'_refused',exc.diag.message_primary,'final review schema differs from the reviewed one');c.rollback()
            else:raise AssertionError(name)
        c.execute(read('051_gm_final_review.proposal.sql'),prepare=False);c.commit();refused('too_early')
        for name in ('054_gm_final_customer_status','059_gm_review_source_role','067_gm_customer_draft'):c.execute(read(name+'.proposal.sql'),prepare=False);c.commit()
        c.execute("INSERT INTO snapshot_v1.membership VALUES (%s,'gm-final-probe','artifact_evidence',true)",(tenant,));c.commit()
    api=GMFinalReview(factory('gm_final_review_writer'),expected_database=pg.DB);count=lambda:len(api.sources(key,parent,'gm-final-probe'))
    # A customer without an OpenAI key could never have the draft reviewed.
    expect('final_before_addon',count(),0 if case in ('deepseek-only','deepseek-fresh') else 6)
    with admin() as c:
        sig='snapshot_v1.gm_final_source_rows(text,text,text,bigint,text)'
        c.execute('GRANT EXECUTE ON FUNCTION '+sig+' TO queue_runtime');c.commit();refused('other_grant');c.execute('REVOKE EXECUTE ON FUNCTION '+sig+' FROM queue_runtime');c.commit()
        c.execute(addon,prepare=False);c.commit();refused('second_time')
    if case=='deepseek-fresh':
        # The A02 and A14 work of this customer was consented for DeepSeek.
        expect('final_role_sources_still_closed',count(),0)
        with admin() as c:
            addon=read('role_deepseek_final_v1.proposal.sql');sig='snapshot_v1.gm_final_a14_review_source_rows'
            c.execute('GRANT EXECUTE ON FUNCTION '+sig+' TO PUBLIC');c.commit();refused('role_public');c.execute('REVOKE EXECUTE ON FUNCTION '+sig+' FROM PUBLIC');c.commit()
            c.execute(addon,prepare=False);c.commit();refused('role_second_time')
    expect('final_after_addon',count(),6)
    own,other=('deepseek_vault','customer_api_vault') if case.startswith('deepseek') else ('customer_api_vault','deepseek_vault')
    with admin() as c:
        def without(name,table,change,wanted):
            """Disposable administrator only: the exact row is put back afterwards."""
            c.execute("SET session_replication_role=replica");c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.'+table);c.execute(change);c.commit()
            expect('final_'+name,count(),wanted)
            c.execute('DELETE FROM snapshot_v1.'+table);c.execute('INSERT INTO snapshot_v1.'+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.execute('RESET session_replication_role');c.commit()
        without('own_key_gone',own,'DELETE FROM snapshot_v1.'+own,0)
        without('own_cap_changed',own,'UPDATE snapshot_v1.'+own+' SET monthly_cap_minor=monthly_cap_minor+1',0)
        without('other_key_irrelevant',other,'DELETE FROM snapshot_v1.'+other,6)
    expect('final_rows_back',count(),6)
    import role_provider_055 as a13
    a13.downstream(shared['db'],admin,expect,'a13_result_final_sources',count,0)
    if case=='normal':
        from gm_union_overlay import there_and_back
        there_and_back(admin,expect,count)
    shared['final_installed']=True
def run(shared,key,parent,private_read,case):
    expect=shared['expect'];install(shared,key,parent,case)
    from gm_final_review_051 import run_final_review
    from gm_customer_draft_067 import run_draft_browser
    review,actor=run_final_review(shared,key,parent,private_read(key,parent),private_read)
    import role_provider_055 as a13
    a13.downstream(shared['db'],shared['admin'],expect,'a13_result_final_review',lambda:review.accepted_current(key,parent,actor),False)
    if a13.EARLY:expect('final_review_open_again',review.accepted_current(key,parent,actor),True)
    import customer_run_case
    customer_run_case.accepted()
    run_draft_browser(shared,key=key,parent=parent,reviewer=actor,private_read=private_read,revoke=shared['revoke_a02'])
    expect('final_stale_after_source_revoked',review.accepted_current(key,parent,actor),False)
