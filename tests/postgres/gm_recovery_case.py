"""Full GM schema (019-048, both GM speed proposals, owner password, gates) with
real fixture rows: dump, fenced restore into a second cluster, exact comparison.
Disposable CI only."""
import os,secrets,subprocess,tempfile
import w07_service_harness as pg
from internal.recovery.fenced_restore import fence_source,fenced_restore,gate_problems
from internal.recovery.quarantine import RecoveryQuarantine

_ACL="ARRAY(SELECT coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text||':'||b.rolname FROM aclexplode(coalesce({acl},acldefault('{kind}',{owner}))) x LEFT JOIN pg_roles g ON g.oid=x.grantee JOIN pg_roles b ON b.oid=x.grantor ORDER BY 1)::text"
_USER="n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND NOT EXISTS(SELECT 1 FROM pg_depend e WHERE e.objid={oid} AND e.deptype='e')"
CATALOG={
 'schemas':"SELECT n.nspname,pg_get_userbyid(n.nspowner),"+_ACL.format(acl='n.nspacl',kind='n',owner='n.nspowner')+" FROM pg_namespace n WHERE "+_USER.format(oid='n.oid'),
 'functions':"SELECT p.oid::regprocedure::text,pg_get_userbyid(p.proowner),md5(pg_get_functiondef(p.oid)),"+_ACL.format(acl='p.proacl',kind='f',owner='p.proowner')+" FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE p.prokind='f' AND "+_USER.format(oid='p.oid'),
 'relations':"SELECT c.oid::regclass::text,c.relkind::text,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity,"+_ACL.format(acl='c.relacl',kind='r',owner='c.relowner')+" FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND "+_USER.format(oid='c.oid'),
 'columns':"SELECT c.oid::regclass::text,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,coalesce(pg_get_expr(d.adbin,d.adrelid),''),coalesce(a.attacl::text,'') FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum) WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m') AND "+_USER.format(oid='c.oid'),
 'policies':"SELECT schemaname,tablename,policyname,permissive,roles::text,cmd,coalesce(qual,''),coalesce(with_check,'') FROM pg_policies",
 'triggers':"SELECT pg_get_triggerdef(t.oid),t.tgenabled::text FROM pg_trigger t WHERE NOT t.tgisinternal",
 'indexes':"SELECT schemaname,indexname,indexdef FROM pg_indexes WHERE schemaname NOT IN ('pg_catalog','information_schema') AND left(schemaname,3)<>'pg_'",
 'constraints':"SELECT k.conrelid::regclass::text,k.conname,k.contype::text,k.convalidated,CASE WHEN k.contype='c' THEN '' ELSE pg_get_constraintdef(k.oid) END FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE "+_USER.format(oid='k.oid'),
}
# Not compared as text: CHECK expressions (PostgreSQL regroups ANDs when it reads them again).
def inventory(db):
    out={k:sorted(map(repr,db.execute(q).fetchall())) for k,q in CATALOG.items()}
    tables=[r[0] for r in db.execute("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND "+_USER.format(oid='c.oid')).fetchall()]
    out['rows']=sorted(repr((t,db.execute("SELECT count(*),md5(coalesce(string_agg(x::text,E'\\n' ORDER BY x::text COLLATE \"C\"),'')) FROM "+t+" x").fetchone())) for t in tables)
    return out

def run(expect,*,zone,start):
    def cli(command,port,*args,db=pg.DB,stdin=None,check=True):
        p=subprocess.run(["/usr/lib/postgresql/16/bin/"+command,"-h",pg.HOST,"-p",str(port),"-U",pg.ADMIN_USER,*(("-d",db) if db else ()),*args],
            env={**os.environ,"PGPASSWORD":pg.ADMIN_PASSWORD},input=stdin,capture_output=True,text=True,timeout=120)
        if check and p.returncode:raise AssertionError(command+" "+p.stderr[-600:])
        return p.stdout
    with pg.admin_connect(pg.DB) as c:
        for role in ('owner_password_runtime','recovery_operator','profile_owner'):
            if c.execute('SELECT count(*) FROM pg_roles WHERE rolname=%s',(role,)).fetchone()==(0,):
                pg.ROLES[role]=secrets.token_hex(24);c.execute('CREATE ROLE "'+role+'" LOGIN PASSWORD \''+pg.ROLES[role]+"' NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as c:
        for name in ('owner_password_v1.sql','owner_recovery_gate_v1.proposal.sql'):c.execute((pg.ROOT/'internal/db'/name).read_text(),prepare=False)
    with pg.admin_connect(pg.DB) as c:
        missing=gate_problems(c);profile=sorted(r[0] for r in c.execute("SELECT 'profile_v1.'||tablename FROM pg_tables WHERE schemaname='profile_v1'").fetchall())
        expect('recovery_profile_tables_found_ungated',missing,profile);expect('recovery_profile_tables_exist',len(profile)>0,True)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.write_recovery_gate() TO profile_owner')
    with pg.admin_connect(pg.DB) as c:
        c.execute('SET SESSION AUTHORIZATION profile_owner')
        c.execute((pg.ROOT/'internal/db/profile_recovery_gate_v1.proposal.sql').read_text(),prepare=False)
    with pg.admin_connect(pg.DB) as c:
        expect('recovery_full_schema_gated',gate_problems(c),[])
        before=inventory(c)
        expect('recovery_time_zones_in_archive',c.execute('SELECT count(*)>400 FROM snapshot_v1.known_time_zone').fetchone(),(True,))
    source,target=pg.PORT,os.environ['RESTORE_PGPORT'];roles=cli('pg_dumpall',source,'--roles-only',db=None)
    role_query="SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,coalesce(rolconfig::text,''),coalesce(rolvaliduntil::text,'') FROM pg_roles WHERE left(rolname,3)<>'pg_' ORDER BY 1"
    member_query="SELECT r.rolname,m.rolname FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.roleid JOIN pg_roles m ON m.oid=a.member WHERE left(m.rolname,3)<>'pg_' ORDER BY 1,2"
    def role_state():
        with pg.admin_connect() as c:return c.execute(role_query).fetchall(),c.execute(member_query).fetchall(),c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()
    source_roles=role_state()
    with tempfile.TemporaryDirectory(prefix='smarton-gm-restore-') as directory:
        archive=directory+'/synthetic.dump';cli('pg_dump',source,'--format=custom','--file='+archive)
        expect('recovery_source_fenced',fence_source(pg.admin_connect,pg.DB),True)
        expect('recovery_gm_process_refused_on_fenced_source',start()[0],78)
        pg.PORT=target
        # The administrator already exists there; everything else must be new.
        cli('psql',target,'-X','-q',db='postgres',stdin=roles)
        target_roles=role_state()
        expect('recovery_second_cluster',source_roles[2]!=target_roles[2],True)
        expect('recovery_roles_identical',target_roles[:2],source_roles[:2])
        seen={}
        def load():
            cli('pg_restore',target,'--exit-on-error','--single-transaction',archive)
            with pg.admin_connect(pg.DB) as c:seen.update(inventory(c))
        operator=RecoveryQuarantine(lambda:pg.connect('recovery_operator',pg.ROLES['recovery_operator']),expected_database=pg.DB)
        with pg.admin_connect() as c:c.execute('ALTER ROLE recovery_operator PASSWORD \''+pg.ROLES['recovery_operator']+"'")
        expect('recovery_fenced_restore',fenced_restore(pg.admin_connect,pg.DB,'snapshot_owner',load,operator.quarantine),True)
        for k in before:
            a,b=set(before[k]),set(seen[k])
            if a!=b:raise AssertionError('restored '+k+' only source '+repr(sorted(a-b)[:3])[:500]+' only target '+repr(sorted(b-a)[:3])[:500])
            expect('recovery_identical_'+k+'_'+str(len(b)),len(before[k]),len(seen[k]))
    def refused(name,user,statement,args=()):
        with pg.admin_connect(pg.DB) as c:
            if user:c.execute('SET SESSION AUTHORIZATION "'+user+'"')
            try:c.execute(statement,args)
            except Exception as exc:expect(name,'recovery quarantine' in str(exc),True)
            else:raise AssertionError(name+' accepted')
    for verb,statement in (('insert',"INSERT INTO snapshot_v1.known_time_zone VALUES('Fake/Zone')"),('update',"UPDATE snapshot_v1.known_time_zone SET name='Fake/Zone' WHERE name='UTC'"),
        ('delete',"DELETE FROM snapshot_v1.known_time_zone"),('truncate',"TRUNCATE snapshot_v1.known_time_zone")):
        for user in (None,'snapshot_owner'):refused('recovery_time_zone_'+verb+'_'+(user or 'administrator'),user,statement)
    with pg.admin_connect(pg.DB) as c:tables=[r[0] for r in c.execute("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p') AND n.nspname IN ('snapshot_v1','profile_v1','owner_password_v1') ORDER BY 1").fetchall()]
    for t in tables:refused('recovery_no_write_'+t,None,'DELETE FROM '+t+' WHERE false')
    # A table damaged by an administrator who switches the gate off is still found.
    with pg.admin_connect(pg.DB) as c:
        c.execute('ALTER TABLE snapshot_v1.known_time_zone DISABLE TRIGGER a_recovery_gate')
        expect('recovery_disabled_time_zone_gate_found',gate_problems(c),['snapshot_v1.known_time_zone'])
        c.execute('ALTER TABLE snapshot_v1.known_time_zone ENABLE TRIGGER a_recovery_gate')
        expect('recovery_gate_complete_again',gate_problems(c),[])
        again=inventory(c)
        changed=sorted(set(again['rows'])^set(seen['rows']))
        expect('recovery_only_quarantine_changed_rows',sorted({eval(r)[0] for r in changed})[:6],['snapshot_v1.customer_session','snapshot_v1.recovery_control'])
    pg.PORT=source
