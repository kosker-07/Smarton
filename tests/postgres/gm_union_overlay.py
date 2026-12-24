"""Applies the reviewed GM proposals and the one-schema union to the fixture, and
proves that the union refuses a schema it was not generated for."""
import w07_service_harness as pg
UNION='gm_deepseek_union_v1.proposal.sql'
def read(name):return (pg.ROOT/'internal/db'/name).read_text()
def apply_gm_union(c,db,expect):
    for name in ('044_gm_exact_worker.proposal.sql','044_gm_shared_union.integration.sql','048_gm_strict_predecessor_gate.proposal.sql','gm_review_rows_once_v1.proposal.sql'):
        c.execute(read(name),prepare=False)
    c.commit()
    union=read(UNION);state=lambda:c.execute("""SELECT to_regclass('snapshot_v1.deepseek_vault') IS NULL,
        (SELECT encode(sha256(convert_to(string_agg(pg_get_functiondef(p.oid),'' ORDER BY p.oid::regprocedure::text),'UTF8')),'hex') FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.prokind='f'),
        (SELECT encode(sha256(convert_to(string_agg(conrelid::regclass::text||conname||pg_get_constraintdef(oid),'' ORDER BY conrelid::regclass::text,conname),'UTF8')),'hex') FROM pg_constraint WHERE connamespace='snapshot_v1'::regnamespace)""").fetchone()
    clean=state();c.commit();expect('GM_union_not_there_yet',clean[0],True)
    def refused(name,sql,message):
        try:c.execute(sql,prepare=False)
        except Exception as exc:expect('GM_union_'+name+'_refused',exc.diag.message_primary,message);c.rollback()
        else:raise AssertionError(name)
    sig='snapshot_v1.customer_vault_gm_ready(text,text,text,text,text,text)'
    original=c.execute('SELECT pg_get_functiondef(%s::regprocedure)',(sig,)).fetchone()[0]
    assert original.count('RETURN false')==1
    for name,drift,undo in (('changed_body',original.replace('RETURN false','RETURN  false'),original),('changed_rights','ALTER FUNCTION '+sig+' SECURITY INVOKER','ALTER FUNCTION '+sig+' SECURITY DEFINER'),
        ('public_function','GRANT EXECUTE ON FUNCTION '+sig+' TO PUBLIC','REVOKE EXECUTE ON FUNCTION '+sig+' FROM PUBLIC'),('changed_owner','ALTER FUNCTION '+sig+' OWNER TO smarton_ci','ALTER FUNCTION '+sig+' OWNER TO snapshot_owner')):
        c.execute(drift,prepare=False);c.commit();refused(name,union,'GM schema differs from the reviewed one');c.execute(undo,prepare=False);c.commit()
    # A failure in the very last step leaves nothing behind.
    end=union.rindex('COMMIT;');refused('late_failure',union[:end]+"DO $x$ BEGIN RAISE EXCEPTION 'late'; END $x$;\n"+union[end:],'late')
    expect('GM_union_refusals_changed_nothing',state(),clean);c.commit()
    c.execute(union,prepare=False);c.commit()
    refused('second_time',union,'GM schema without DeepSeek required')
    with db('snapshot_owner') as o:o.execute(read('gm_timezone_lookup_v1.proposal.sql'),prepare=False)
