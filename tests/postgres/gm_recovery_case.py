"""Full GM schema (019-048, both GM speed proposals, owner password, gates) with
real fixture rows: dump, fenced restore into a second cluster, exact comparison.
Disposable CI only."""
import hmac,json,os,secrets,subprocess,sys,time
from concurrent.futures import ThreadPoolExecutor
import w07_service_harness as pg
from hashlib import sha256
from internal.recovery.fenced_restore import fence_source,gate_problems
from internal.recovery.restore_ledger import RestoreLedger,LedgerError,PgAnchor,enroll,destruction_receipt,_mac
from internal.recovery.restore_backup import restore_backup,Target,RestoreError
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

def make_anchor(name):
    """Fixture: its own database. In real use this is a third server."""
    with pg.admin_connect() as c:
        for role in ('restore_anchor_owner','restore_anchor_writer'):
            if c.execute('SELECT count(*) FROM pg_roles WHERE rolname=%s',(role,)).fetchone()==(0,):
                pg.ROLES[role]=secrets.token_hex(24);c.execute('CREATE ROLE '+role+' LOGIN PASSWORD \''+pg.ROLES[role]+"' NOINHERIT")
        c.execute('CREATE DATABASE '+name)
    with pg.admin_connect(name) as c:c.execute((pg.ROOT/'internal/db/restore_anchor_v1.proposal.sql').read_text(),prepare=False)
    host,port,password=pg.HOST,pg.PORT,pg.ROLES['restore_anchor_writer']
    return PgAnchor(lambda:pg.psycopg.connect(host=host,port=port,dbname=name,user='restore_anchor_writer',password=password),name)

def ledger_checks(expect,said,anchor,anchor_port):
    """Real files, threads, a killed process and a real anchor database."""
    def refused(name,code,call):
        try:call()
        except LedgerError as exc:expect('recovery_ledger_'+name+'_refused',str(exc),code)
        else:raise AssertionError(name)
    def backup(generation,archive=None,at=0,**mark):
        return {**said,'generation':generation,'capturedAt':said['capturedAt']+at,'watermark':{**said['watermark'],**mark},
            'parts':{**said['parts'],'archive':{'bytes':1,'sha256':sha256((archive or 'archive %d'%generation).encode()).hexdigest()}}}
    base='/var/lib/smarton/restore-record';root=base+'/one';path=root+'/restore-ledger';os.mkdir(root,0o700)
    key,checker=secrets.token_bytes(32),secrets.token_bytes(32);target_port=pg.PORT
    with pg.admin_connect() as c:here=c.execute('SELECT system_identifier::text FROM pg_control_system()').fetchone()[0]
    place={'system':here,'database':'not_there'};other={'system':here,'database':'postgres'}
    said={**said,'sourceSystem':'1'}
    refused('lost','ledger missing',lambda:RestoreLedger(root,(os.stat(root).st_dev,os.stat(root).st_ino),anchor,key).start(backup(1),place))
    ident=enroll(root,anchor);book=RestoreLedger(root,ident,anchor,key)
    refused('second_enroll','ledger exists',lambda:enroll(root,anchor))
    refused('target_is_source','target is the source',lambda:book.start(backup(1),{**place,'system':'1'}))
    def attempt(_):
        try:return ('started',RestoreLedger(root,ident,anchor,key).start(backup(1),place))
        except LedgerError as exc:return (str(exc),None)
    with ThreadPoolExecutor(8) as pool:got=sorted(pool.map(attempt,range(8)))
    expect('recovery_ledger_one_winner',[g[0] for g in got],['restore unresolved']*7+['started']);first=got[-1][1]
    refused('next_while_unresolved','restore unresolved',lambda:book.start(backup(2,at=1),place))
    refused('floor_while_unresolved','restore unresolved',lambda:book.floor())
    refused('ending_another_attempt','no such attempt',lambda:book.done('0'*64))
    unresolved=open(path,'rb').read();book.done(first);done=open(path,'rb').read()
    write=lambda raw:open(path,'wb').write(raw)
    # Same number of lines, correctly signed, another ending: DONE -> TARGET_DESTROYED.
    event=json.loads(done.split(b'\n')[1].rpartition(b' ')[0]);event.update(kind='TARGET_DESTROYED',evidence='a'*64)
    body=json.dumps(event,sort_keys=True,separators=(',',':')).encode();forged=unresolved+body+b' '+_mac(b'restore-ledger-v1',body,key)+b'\n'
    write(forged);refused('same_count_other_ending','ledger does not fit the anchor',lambda:book.start(backup(1),place))
    refused('same_count_settle','nothing to settle',lambda:book.settle())
    for field,value in (('generation',9),('archiveSHA256','b'*64)):
        e=json.loads(unresolved.rpartition(b' ')[0]);e['backup'][field]=value;b=json.dumps(e,sort_keys=True,separators=(',',':')).encode()
        write(b+b' '+_mac(b'restore-ledger-v1',b,key)+b'\n'+done.split(b'\n')[1]+b'\n');refused('changed_'+field,'ledger chain',lambda:book.floor())
        write(b+b' '+unresolved.rpartition(b' ')[2]+done.split(b'\n')[1]+b'\n');refused('unsigned_'+field,'ledger signature',lambda:book.floor())
    e=json.loads(unresolved.rpartition(b' ')[0]);e['target']['database']='elsewhere';b=json.dumps(e,sort_keys=True,separators=(',',':')).encode()
    write(b+b' '+_mac(b'restore-ledger-v1',b,key)+b'\n');refused('changed_target','ledger does not fit the anchor',lambda:book.floor())
    write(unresolved);refused('older_copy','ledger does not fit the anchor',lambda:book.floor())
    write(b'');refused('emptied','ledger does not fit the anchor',lambda:book.start(backup(2,at=1),place));write(done)
    refused('other_key','ledger signature',lambda:RestoreLedger(root,ident,anchor,checker).floor())
    refused('ending_twice','no such attempt',lambda:book.done(first))
    refused('used_backup','backup used',lambda:book.start(backup(1),place))
    refused('same_archive_signed_again','backup used',lambda:book.start(backup(2,'archive 1',at=1),place))
    refused('old_time_new_number','backup older',lambda:book.start(backup(2),place))
    refused('old_counters_new_number','backup older',lambda:book.start(backup(2,at=1,dispatches=said['watermark']['dispatches']-1),place))
    # The process dies after the line is written and before the anchor hears of it.
    code="import json,os,signal,sys\nfrom internal.recovery.restore_ledger import RestoreLedger\nclass A:\n    def read(self):return int(sys.argv[4]),sys.argv[5]\n    def advance(self,*a):os.kill(os.getpid(),signal.SIGKILL)\nd=json.load(sys.stdin)\nRestoreLedger(sys.argv[1],(int(sys.argv[2]),int(sys.argv[3])),A(),bytes.fromhex(d['key'])).start(d['said'],d['target'])"
    expect('recovery_ledger_process_killed',subprocess.run([sys.executable,'-c',code,root,*map(str,ident),*map(str,anchor.read())],cwd=pg.ROOT,env={'PATH':os.environ['PATH'],'PYTHONPATH':str(pg.ROOT)},
        input=json.dumps({'key':key.hex(),'said':backup(2,at=1),'target':place}).encode(),timeout=20).returncode,-9)
    refused('after_crash','ledger does not fit the anchor',lambda:book.start(backup(2,at=1),place))
    book.settle();refused('settled_is_unresolved','restore unresolved',lambda:book.start(backup(2,at=1),place));refused('settle_twice','nothing to settle',lambda:book.settle())
    second=anchor.read()[1];now=int(time.time());end=lambda receipt,**k:book.destroyed(second,receipt,**{'checker_key':checker,'now':now,**k})
    receipt=lambda step=second,where=place,at=now,k=checker:destruction_receipt(pg.admin_connect,step,where,now=at,key=k)
    refused('target_still_there','target not destroyed',lambda:receipt(where=other))
    refused('receipt_other_server','target server',lambda:receipt(where={**place,'system':'2'}))
    for name,value,error in (('word_only',b'destroyed','receipt signature'),('no_receipt',None,'receipt signature'),('receipt_ledger_key',receipt(k=key),'receipt signature'),('receipt_other_attempt',receipt(step=first),'receipt'),
        ('receipt_other_target',receipt(where={**place,'database':'also_not_there'}),'receipt'),('receipt_old',receipt(at=now-601),'receipt'),('receipt_future',receipt(at=now+5),'receipt')):refused(name,error,lambda:end(value))
    refused('one_key_for_both','checker key',lambda:end(receipt(k=key),checker_key=key))
    end(receipt());refused('receipt_twice','no such attempt',lambda:end(receipt()))
    refused('other_backup_same_number','backup used',lambda:book.start(backup(2,'other',at=1),place))
    expect('recovery_ledger_repeat_with_receipt',book.floor(),1);third=book.start(backup(2,at=1),place);book.done(third)
    refused('repeat_after_done','backup used',lambda:book.start(backup(2,at=1),place))
    with open(path+'.new','w') as f:f.write('half')
    book.done(book.start(backup(3,at=2),place));expect('recovery_ledger_half_write_ignored',(book.floor(),anchor.read()[0]),(3,8))
    raw=open(path,'rb').read();write(raw[:-1]);refused('cut','ledger damaged',lambda:book.floor());write(raw)
    os.link(path,base+'/link');refused('second_name','ledger damaged',lambda:book.floor());os.unlink(base+'/link')
    os.rename(root,base+'/old');os.mkdir(root,0o700);refused('new_directory','ledger directory exchanged',lambda:book.floor())
    os.rmdir(root);os.symlink(base+'/old',root);refused('linked_directory','record directory',lambda:book.floor())
    os.unlink(root);os.rename(base+'/old',root);expect('recovery_ledger_original_back',book.floor(),3)
    os.chmod(base,0o770);refused('open_parent','record directory',lambda:book.floor());os.chmod(base,0o700)
    os.unlink(path);os.symlink('/etc/hostname',path);refused('linked_file','ledger missing',lambda:book.floor())
    # The anchor itself: one step at a time, never back, no table access.
    expect('recovery_anchor_wrong_step',(anchor.advance(7,'0'*64,'c'*64),anchor.advance(8,'0'*64,'c'*64),anchor.read()[0]),(False,False,8))
    pg.PORT=anchor_port
    for user,statement in (('restore_anchor_writer','SELECT * FROM restore_anchor_v1.step'),('restore_anchor_writer',"INSERT INTO restore_anchor_v1.step VALUES(9,repeat('d',64))"),
        ('restore_anchor_owner','DELETE FROM restore_anchor_v1.step WHERE seq=8'),('restore_anchor_owner',"UPDATE restore_anchor_v1.step SET digest=repeat('d',64) WHERE seq=8"),('restore_anchor_owner','TRUNCATE restore_anchor_v1.step')):
        with pg.admin_connect('anchor_one') as c:
            c.execute('SET SESSION AUTHORIZATION '+user)
            try:c.execute(statement)
            except Exception as exc:expect('recovery_anchor_'+user+'_'+statement.split()[0]+'_refused',exc.sqlstate,'42501' if user.endswith('writer') else 'P0001')
            else:raise AssertionError(statement)
    pg.PORT=target_port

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
    vault='/var/lib/smarton/restore-record/real';os.mkdir(vault,0o700)
    # The anchors live on the other server; the target gets no extra role.
    pg.PORT=source;trial=make_anchor('anchor_one');pg.PORT=target;ledger_checks(expect,verify(manifest,files,**good),trial,source)
    ledger_key,checker=secrets.token_bytes(32),secrets.token_bytes(32);pg.PORT=source;anchor=make_anchor('anchor_real');ident=enroll(vault,anchor);pg.PORT=target
    book=RestoreLedger(vault,ident,anchor,ledger_key);seen={}
    with pg.admin_connect() as c:target_system=c.execute('SELECT system_identifier::text FROM pg_control_system()').fetchone()[0]
    def inspect(db):
        """Only looks; what the archive must contain was signed at the source."""
        seen.update(inventory(db))
        expect('recovery_checks_same_meaning_'+str(len(source_checks)),check_problems(db,source_checks),[])
        # A weaker rule with the same name on the same table must be found.
        with db.transaction(force_rollback=True):
            row=('snapshot_v1.budget',next(n for o,n,d in source_checks if o=='snapshot_v1.budget' and 'settled' in source_checks[(o,n,d)] and 'held' in source_checks[(o,n,d)]),False)
            db.execute('ALTER TABLE snapshot_v1.budget DROP CONSTRAINT "'+row[1]+'"');db.execute('ALTER TABLE snapshot_v1.budget ADD CONSTRAINT "'+row[1]+'" CHECK (held>=0 OR settled>=0)')
            expect('recovery_weaker_check_found',check_problems(db,source_checks),[row])
        return shape(seen)
    def operator_login():
        roles=role_state();expect('recovery_roles_identical',(roles[0],roles[1]),([r for r in source_roles[0]],source_roles[1]))
        with pg.admin_connect() as c:c.execute('ALTER ROLE recovery_operator PASSWORD \''+pg.ROLES['recovery_operator']+"'")
    operator=RecoveryQuarantine(lambda:pg.connect('recovery_operator',pg.ROLES['recovery_operator']),expected_database=pg.DB)
    parts=dict(system=target_system,database=pg.DB,owner='snapshot_owner',host=pg.HOST,port=int(target),user=pg.ADMIN_USER,password=pg.ADMIN_PASSWORD,admin=pg.admin_connect,prepare_operator=operator_login,quarantine=operator.quarantine,inventory_sha256=inspect)
    call=dict(names,keys={'backup-1':key},clock=lambda:taken+60)
    def databases():
        with pg.admin_connect() as c:return c.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone()[0]
    def stopped(name,code,change=None,sent=files,raw=manifest,**more):
        try:restore_backup(raw,sent,book,Target(**{**parts,**(change or {})}),**{**call,**more})
        except (ManifestError,LedgerError,RestoreError) as exc:expect('recovery_restore_'+name,(str(exc),databases()),(code,0))
        else:raise AssertionError(name)
    stopped('bad_manifest','manifest signature',raw=manifest[:-1]+(b'0' if manifest[-1:]!=b'0' else b'1'))
    stopped('other_target','target identity',{'system':'5'});stopped('changed_bytes','backup changed',sent={**files,'archive':files['roles']})
    expect('recovery_refusals_use_nothing',anchor.read()[0],0)
    # The manifest runs out while the attempt is being written down.
    times=iter((taken+60,taken+3600));stopped('expired_before_start','manifest expired',clock=lambda:next(times))
    with pg.admin_connect() as c:expect('recovery_no_role_loaded',c.execute("SELECT count(*) FROM pg_roles WHERE rolname='snapshot_owner'").fetchone(),(0,))
    stopped('does_not_repeat','restore unresolved')
    step=anchor.read()[1];when=int(time.time());book.destroyed(step,destruction_receipt(pg.admin_connect,step,{'system':target_system,'database':pg.DB},now=when,key=checker),checker_key=checker,now=when)
    # The caller's mapping changes after the check; the checked bytes are used.
    moving=dict(files)
    class Swapping:
        def __getattr__(self,name):return getattr(book,name)
        def start(self,*a):moving.update(archive=b'not a backup',roles=b'CREATE ROLE smuggled SUPERUSER;');return book.start(*a)
    restore_backup(manifest,moving,Swapping(),Target(**parts),**call)
    with pg.admin_connect() as c:expect('recovery_changed_mapping_not_loaded',(moving['archive'],c.execute("SELECT count(*) FROM pg_roles WHERE rolname='smuggled'").fetchone()[0],databases()),(b'not a backup',0,1))
    expect('recovery_second_cluster',source_roles[2]!=role_state()[2],True)
    try:restore_backup(manifest,files,book,Target(**parts),**call)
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
