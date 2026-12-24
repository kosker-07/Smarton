"""Full GM schema (019-048, both GM speed proposals, owner password, gates) with
real fixture rows: dump, fenced restore into a second cluster, exact comparison.
Disposable CI only."""
import hmac,json,os,secrets,subprocess,sys,time
from concurrent.futures import ThreadPoolExecutor
import w07_service_harness as pg
from hashlib import sha256
from internal.recovery.fenced_restore import fence_source,fenced_restore,gate_problems
from internal.recovery.generation_record import GenerationRecord,GenerationError,enroll,DONE,DESTROYED
from internal.recovery.restore_backup import restore_backup
from internal.recovery.quarantine import RecoveryQuarantine
from internal.recovery.backup_manifest import sign,verify,watermark,ManifestError

_ACL="ARRAY(SELECT coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text||':'||b.rolname FROM aclexplode(coalesce({acl},acldefault('{kind}',{owner}))) x LEFT JOIN pg_roles g ON g.oid=x.grantee JOIN pg_roles b ON b.oid=x.grantor ORDER BY 1)::text"
_USER="n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND NOT EXISTS(SELECT 1 FROM pg_depend e WHERE e.objid={oid} AND e.deptype='e')"
CATALOG={
 'schemas':"SELECT n.nspname,pg_get_userbyid(n.nspowner),"+_ACL.format(acl='n.nspacl',kind='n',owner='n.nspowner')+" FROM pg_namespace n WHERE "+_USER.format(oid='n.oid'),
 'functions':"SELECT p.oid::regprocedure::text,pg_get_userbyid(p.proowner),md5(pg_get_functiondef(p.oid)),"+_ACL.format(acl='p.proacl',kind='f',owner='p.proowner')+" FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE p.prokind='f' AND "+_USER.format(oid='p.oid'),
 'relations':"SELECT c.oid::regclass::text,c.relkind::text,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity,"+_ACL.format(acl='c.relacl',kind='r',owner='c.relowner')+" FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND "+_USER.format(oid='c.oid'),
 'columns':"SELECT c.oid::regclass::text,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,coalesce(pg_get_expr(d.adbin,d.adrelid),''),CASE WHEN a.attacl IS NULL THEN '' ELSE ARRAY(SELECT coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text||':'||b.rolname FROM aclexplode(a.attacl) x LEFT JOIN pg_roles g ON g.oid=x.grantee JOIN pg_roles b ON b.oid=x.grantor ORDER BY 1)::text END FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum) WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m') AND "+_USER.format(oid='c.oid'),
 'policies':"SELECT schemaname,tablename,policyname,permissive,roles::text,cmd,coalesce(qual,''),coalesce(with_check,'') FROM pg_policies",
 'triggers':"SELECT pg_get_triggerdef(t.oid),t.tgenabled::text FROM pg_trigger t WHERE NOT t.tgisinternal",
 'indexes':"SELECT schemaname,indexname,indexdef FROM pg_indexes WHERE schemaname NOT IN ('pg_catalog','information_schema') AND left(schemaname,3)<>'pg_'",
 'constraints':"SELECT k.conrelid::regclass::text,k.conname,k.contype::text,k.convalidated,CASE WHEN k.contype='c' THEN '' ELSE pg_get_constraintdef(k.oid) END FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE "+_USER.format(oid='k.oid'),
}
CHECKS="""SELECT k.conrelid::regclass::text,k.conname,pg_get_constraintdef(k.oid),false FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE k.contype='c' AND k.conrelid<>0 AND n.nspname IN ('snapshot_v1','profile_v1','owner_password_v1')
 UNION ALL SELECT k.contypid::regtype::text,k.conname,pg_get_constraintdef(k.oid),true FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE k.contype='c' AND k.contypid<>0 AND n.nspname IN ('snapshot_v1','profile_v1','owner_password_v1')"""
def checks(db):return {(r[0],r[1],r[3]):r[2] for r in db.execute(CHECKS).fetchall()}
def check_problems(db,source):
    """CHECK text may be regrouped when PostgreSQL reads it again. So the source
    text is parsed once more on this server; the result must be exactly what the
    restored constraint says. Everything happens in a transaction that is undone."""
    target=checks(db);bad=sorted(set(source)^set(target))
    with db.transaction(force_rollback=True):
        for (owner,name,domain),text in source.items():
            if (owner,name,domain) in bad:continue
            db.execute(('ALTER DOMAIN ' if domain else 'ALTER TABLE ')+owner+' ADD CONSTRAINT zz_probe '+text+('' if text.endswith('NOT VALID') else ' NOT VALID'))
            got=db.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='zz_probe' AND "+('contypid=%s::regtype' if domain else 'conrelid=%s::regclass'),(owner,)).fetchone()[0]
            if got.removesuffix(' NOT VALID')!=target[(owner,name,domain)].removesuffix(' NOT VALID'):bad.append((owner,name,domain))
            db.execute(('ALTER DOMAIN ' if domain else 'ALTER TABLE ')+owner+' DROP CONSTRAINT zz_probe')
    return bad
def inventory(db):
    out={k:sorted(map(repr,db.execute(q).fetchall())) for k,q in CATALOG.items()}
    tables=[r[0] for r in db.execute("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND "+_USER.format(oid='c.oid')).fetchall()]
    out['rows']=sorted(repr((t,db.execute("SELECT count(*),encode(sha256(convert_to(coalesce(string_agg(x::text,E'\\n' ORDER BY x::text COLLATE \"C\"),''),'UTF8')),'hex') FROM "+t+" x").fetchone())) for t in tables)
    return out

def record_checks(expect,said):
    """The record of used backups, with real files, threads and a killed process."""
    def refused(name,code,call):
        try:call()
        except GenerationError as exc:expect('recovery_record_'+name+'_refused',str(exc),code)
        else:raise AssertionError(name)
    def backup(generation,archive=None,at=0,**mark):
        return {**said,'generation':generation,'capturedAt':said['capturedAt']+at,'watermark':{**said['watermark'],**mark},
            'parts':{**said['parts'],'archive':{'bytes':1,'sha256':sha256((archive or 'archive %d'%generation).encode()).hexdigest()}}}
    base='/var/lib/smarton/restore-record';root=base+'/one';path=root+'/restore-attempts';os.mkdir(root,0o700)
    refused('lost',"record missing",lambda:GenerationRecord(root,(os.stat(root).st_dev,os.stat(root).st_ino),0).take(backup(1)))
    ident=enroll(root);at=lambda n:GenerationRecord(root,ident,n)
    refused('second_enroll','record exists',lambda:enroll(root))
    def attempt(_):
        try:return at(0).take(backup(1))
        except GenerationError as exc:return str(exc)
    with ThreadPoolExecutor(8) as pool:got=list(pool.map(attempt,range(8)))
    expect('recovery_record_one_winner',(got.count(1),got.count('record does not fit the note')),(1,7))
    refused('next_while_unresolved','restore unresolved',lambda:at(1).take(backup(2,at=1)))
    refused('floor_while_unresolved','restore unresolved',lambda:at(1).floor())
    refused('closing_another_attempt','no such attempt',lambda:at(1).close(2,DONE))
    at(1).close(1,DONE);refused('closing_twice','no such attempt',lambda:at(1).close(1,DESTROYED))
    refused('used_backup','backup used',lambda:at(1).take(backup(1)))
    refused('same_archive_signed_again','backup used',lambda:at(1).take(backup(2,'archive 1',at=1)))
    refused('old_time_new_number','backup older',lambda:at(1).take(backup(2,at=0)))
    refused('old_counters_new_number','backup older',lambda:at(1).take(backup(2,at=1,dispatches=said['watermark']['dispatches']-1)))
    # The process dies right after starting attempt 2.
    code="import json,os,signal,sys\nfrom internal.recovery.generation_record import GenerationRecord\nGenerationRecord(sys.argv[1],(int(sys.argv[2]),int(sys.argv[3])),1).take(json.load(sys.stdin))\nos.kill(os.getpid(),signal.SIGKILL)"
    expect('recovery_record_process_killed',subprocess.run([sys.executable,'-c',code,root,*map(str,ident)],cwd=pg.ROOT,env={'PATH':os.environ['PATH'],'PYTHONPATH':str(pg.ROOT)},input=json.dumps(backup(2,at=1)).encode(),timeout=20).returncode,-9)
    refused('after_crash_old_note','record does not fit the note',lambda:at(1).take(backup(2,at=1)))
    refused('after_crash','restore unresolved',lambda:at(2).take(backup(2,at=1)))
    at(2).close(2,DESTROYED)
    refused('other_backup_same_number','backup used',lambda:at(2).take(backup(2,'other',at=1)))
    expect('recovery_record_repeat_after_target_destroyed',(at(2).floor(),at(2).take(backup(2,at=1))),(1,3));at(3).close(3,DONE)
    refused('repeat_after_done','backup used',lambda:at(3).take(backup(2,at=1)))
    with open(path+'.new','w') as f:f.write('half')
    old=open(path,'rb').read()
    expect('recovery_record_half_write_ignored',at(3).take(backup(3,at=2)),4);at(4).close(4,DONE)
    now=open(path,'rb').read();write=lambda raw:open(path,'wb').write(raw)
    write(old);refused('older_copy','record does not fit the note',lambda:at(4).take(backup(4,at=3)))
    write(now[:-2]+b' ]\n');refused('damaged','record damaged',lambda:at(4).floor());write(now)
    os.link(path,base+'/link');refused('second_name','record damaged',lambda:at(4).floor());os.unlink(base+'/link')
    # The directory is exchanged while somebody waits for its lock: no second lock.
    os.rename(root,base+'/old');os.mkdir(root,0o700)
    refused('new_directory','record directory exchanged',lambda:at(4).take(backup(4,at=3)));enroll(root)
    refused('copied_directory','record directory exchanged',lambda:at(4).take(backup(4,at=3)))
    os.unlink(path);os.rmdir(root);os.symlink(base+'/old',root);refused('linked_directory','record directory',lambda:at(4).floor())
    os.unlink(root);os.rename(base+'/old',root);expect('recovery_record_original_back',at(4).floor(),3)
    os.chmod(root,0o750);refused('open_directory','record directory',lambda:at(4).floor());os.chmod(root,0o700)
    os.chmod(base,0o770);refused('open_parent','record directory',lambda:at(4).floor());os.chmod(base,0o700)
    os.unlink(path);os.symlink('/etc/hostname',path);refused('linked_file','record missing',lambda:at(4).floor())
    os.unlink(path);refused('lost_later','record missing',lambda:at(4).take(backup(4,at=3)))

def run(expect,*,start):
    def cli(command,port,*args,db=pg.DB,stdin=None,check=True):
        p=subprocess.run(["/usr/lib/postgresql/16/bin/"+command,"-h",pg.HOST,"-p",str(port),"-U",pg.ADMIN_USER,*(("-d",db) if db else ()),*args],
            env={**os.environ,"PGPASSWORD":pg.ADMIN_PASSWORD},input=stdin,capture_output=True,timeout=120)
        if check and p.returncode:raise AssertionError(command+" "+p.stderr.decode()[-600:])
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
        before=inventory(c);source_checks=checks(c)
        expect('recovery_time_zones_in_archive',c.execute('SELECT count(*)>400 FROM snapshot_v1.known_time_zone').fetchone(),(True,))
    source,target=pg.PORT,os.environ['RESTORE_PGPORT']
    role_query="SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,coalesce(rolconfig::text,''),coalesce(rolvaliduntil::text,'') FROM pg_roles WHERE left(rolname,3)<>'pg_' ORDER BY 1"
    member_query="SELECT r.rolname,m.rolname,g.rolname,a.admin_option,a.inherit_option,a.set_option FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.roleid JOIN pg_roles m ON m.oid=a.member JOIN pg_roles g ON g.oid=a.grantor ORDER BY 1,2,3"
    def role_state():
        with pg.admin_connect() as c:return c.execute(role_query).fetchall(),c.execute(member_query).fetchall(),c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()
    source_roles=role_state()
    # Fence first: nothing may be allowed or spent after the archive is taken.
    expect('recovery_source_fenced',fence_source(pg.admin_connect,pg.DB),True);fenced=int(time.time())
    expect('recovery_gm_process_refused_on_fenced_source',start()[0],78)
    # Both parts after the fence, kept as bytes; no file is read a second time.
    files={'archive':cli('pg_dump',source,'--format=custom'),'roles':cli('pg_dumpall',source,'--roles-only',db=None)}
    with pg.admin_connect(pg.DB) as c:
        mark=watermark(c);after=inventory(c);expect('recovery_nothing_changed_since_fence',after,before)
    shape=lambda found:sha256(json.dumps({k:v for k,v in found.items() if k!='rows'},sort_keys=True).encode()).hexdigest()
    key=secrets.token_bytes(32);names=dict(source_system=source_roles[2][0],database=pg.DB);taken=int(time.time())
    fields=dict(names,generation=7,fenced_at=fenced,captured_at=taken,expires_at=taken+3600,inventory_sha256=shape(after),mark=mark,key_id='backup-1',key=key)
    manifest=sign(files,**fields);good=dict(names,keys={'backup-1':key},now=taken+60,last_generation=6)
    expect('recovery_watermark_real',mark['dispatches']>=5 and mark['receipts']>=5 and mark['heldCents']>=5 and mark['attempts'].get('REVIEW_PENDING',0)>=5,True)
    expect('recovery_manifest_verified',verify(manifest,files,**good)['watermark'],mark)
    def bad(name,code,call):
        try:call()
        except ManifestError as exc:expect('recovery_manifest_'+name+'_refused',str(exc),code)
        else:raise AssertionError(name)
    flip=lambda b:b[:-1]+bytes([b[-1]^1])
    changed=[('archive_byte',manifest,{**files,'archive':flip(files['archive'])},'backup changed'),('archive_shorter',manifest,{**files,'archive':files['archive'][:-1]},'backup changed'),
        ('roles_byte',manifest,{**files,'roles':flip(files['roles'])},'backup changed'),('roles_added',manifest,{**files,'roles':files['roles']+b'ALTER ROLE queue_runtime SUPERUSER;'},'backup changed'),
        ('roles_missing',manifest,{'archive':files['archive']},'backup parts'),('parts_swapped',manifest,{'archive':files['roles'],'roles':files['archive']},'backup changed'),
        ('field',manifest.replace(b'"heldCents":',b'"heldCents":1',1),files,'manifest signature'),('signature',manifest[:-1]+(b'0' if manifest[-1:]!=b'0' else b'1'),files,'manifest signature'),
        ('key_name',manifest.replace(b'backup-1',b'backup-2',1),files,'manifest key'),('unsigned',manifest.rsplit(b'\n',1)[0],files,'manifest shape')]
    for name,raw,parts,code in changed:bad(name,code,lambda:verify(raw,parts,**good))
    for name,change,code in (('other_key',{'keys':{'backup-1':secrets.token_bytes(32)}},'manifest signature'),('other_source',{'source_system':1},'manifest source'),('other_database',{'database':'other'},'manifest source'),
        ('expired',{'now':taken+3600},'manifest expired'),('from_future',{'now':taken-1},'manifest expired'),('no_record',{'last_generation':None},'manifest generation'),('replayed',{'last_generation':7},'manifest generation'),('older',{'last_generation':8},'manifest generation')):bad(name,code,lambda:verify(manifest,files,**{**good,**change}))
    bad('before_fence','manifest order',lambda:sign(files,**{**fields,'fenced_at':taken+10}))
    for name,change,code in (('inventory',{'inventory_sha256':'x'},'manifest inventory'),('watermark_missing',{'mark':{k:v for k,v in mark.items() if k!='heldCents'}},'manifest watermark'),
        ('watermark_negative',{'mark':{**mark,'heldCents':-1}},'manifest watermark'),('watermark_text',{'mark':{**mark,'receipts':'5'}},'manifest watermark'),('watermark_true',{'mark':{**mark,'receipts':True}},'manifest watermark')):bad(name,code,lambda:sign(files,**{**fields,**change}))
    # Even a correctly signed manifest with a wrong shape is refused on reading.
    head,body,_=manifest.split(b'\n');forged=json.loads(body);forged['watermark']['heldCents']=-1;forged=json.dumps(forged,sort_keys=True,separators=(',',':')).encode()
    bad('signed_wrong_shape','manifest watermark',lambda:verify(head+b'\n'+forged+b'\n'+hmac.new(key,head+b'\n'+forged,sha256).hexdigest().encode(),files,**good))
    record_checks(expect,verify(manifest,files,**good))
    vault='/var/lib/smarton/restore-record/real';os.mkdir(vault,0o700);ident=enroll(vault);target_roles=None;said=None
    pg.PORT=target
    seen={}
    def load():
        cli('pg_restore',target,'--exit-on-error','--single-transaction',stdin=files['archive'])
        with pg.admin_connect(pg.DB) as c:
            seen.update(inventory(c));expect('recovery_inventory_as_signed',shape(seen),said['inventorySHA256']);expect('recovery_watermark_identical',watermark(c),mark)
            expect('recovery_checks_same_meaning_'+str(len(source_checks)),check_problems(c,source_checks),[])
            # A weaker rule with the same name on the same table must be found.
            with c.transaction(force_rollback=True):
                row=('snapshot_v1.budget',next(n for o,n,d in source_checks if o=='snapshot_v1.budget' and 'settled' in source_checks[(o,n,d)] and 'held' in source_checks[(o,n,d)]),False)
                c.execute('ALTER TABLE snapshot_v1.budget DROP CONSTRAINT "'+row[1]+'"');c.execute('ALTER TABLE snapshot_v1.budget ADD CONSTRAINT "'+row[1]+'" CHECK (held>=0 OR settled>=0)')
                expect('recovery_weaker_check_found',check_problems(c,source_checks),[row])
    operator=RecoveryQuarantine(lambda:pg.connect('recovery_operator',pg.ROLES['recovery_operator']),expected_database=pg.DB)
    def databases():
        with pg.admin_connect() as c:return c.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone()[0]
    def restore(checked):
        nonlocal said,target_roles
        said=checked
        # The administrator already exists there; everything else must be new.
        cli('psql',target,'-X','-q',db='postgres',stdin=files['roles'])
        target_roles=role_state()
        expect('recovery_second_cluster',source_roles[2]!=target_roles[2],True)
        expect('recovery_roles_identical',target_roles[:2],source_roles[:2])
        with pg.admin_connect() as c:c.execute('ALTER ROLE recovery_operator PASSWORD \''+pg.ROLES['recovery_operator']+"'")
        return fenced_restore(pg.admin_connect,pg.DB,'snapshot_owner',load,operator.quarantine)
    call={k:v for k,v in good.items() if k!='last_generation'};book=lambda n:GenerationRecord(vault,ident,n)
    def never(_):raise AssertionError('restore started')
    try:restore_backup(manifest[:-1]+(b'0' if manifest[-1:]!=b'0' else b'1'),files,book(0),never,**call)
    except ManifestError as exc:expect('recovery_bad_manifest_uses_nothing',(str(exc),book(0).floor(),databases()),('manifest signature',0,0))
    else:raise AssertionError('bad manifest')
    def broken(_):raise OSError('interrupted')
    try:restore_backup(manifest,files,book(0),broken,**call)
    except OSError:pass
    try:restore_backup(manifest,files,book(1),never,**call)
    except GenerationError as exc:expect('recovery_interrupted_restore_does_not_repeat',(str(exc),databases()),('restore unresolved',0))
    else:raise AssertionError('repeated')
    book(1).close(1,DESTROYED)
    expect('recovery_restore_from_used_up_backup',restore_backup(manifest,files,book(1),restore,**call),2)
    try:restore_backup(manifest,files,book(2),never,**call)
    except ManifestError as exc:expect('recovery_restored_backup_does_not_repeat',str(exc),'manifest generation')
    else:raise AssertionError('repeated')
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
