"""Immutable fixture-only root operator app/venv prepared BEFORE approvals.

No credential, request, certificate, role, socket or provider enters staging.
The historical private launch/FD/UID/SQL process remains unchanged; each
invocation still gets a new restrictive temporary FD directory and original
unrenewed permission. Only the repeated app/venv copy is moved before clocks.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json,os,re,shutil,stat,sys,time
from tests.deploy.current115_product_test_peer_root_operator import compile_peer_operator
ROOT=Path(__file__).resolve().parents[2]
MANIFEST="root-operator-prestage.json"
def need(ok):
    if ok is not True:raise ValueError("private operator prestage HOLD")
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def digest(raw):return sha256(raw).hexdigest()
def file_sha(path):
    h=sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):h.update(block)
    return h.hexdigest()
def inode(path,mode):
    a=path.lstat();need(path.is_absolute() and path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,mode))
    return a.st_dev,a.st_ino
def file_identity(path,mode):
    a=path.lstat();need(path.resolve()==path and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,mode,1))
    h=file_sha(path);b=path.lstat();need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
    return h
def tree_sha(root,*,ignore_cache=False):
    """Deterministic relative path/type/content/symlink digest; no raw exported."""
    h=sha256()
    for directory,dirs,files in os.walk(root,followlinks=False):
        d=Path(directory)
        if ignore_cache:
            dirs[:]=[n for n in dirs if n!="__pycache__"]
            files=[n for n in files if n!="__pycache__"]
        for n in sorted(dirs+files):
            p=d/n;rel=p.relative_to(root).as_posix();a=p.lstat()
            if stat.S_ISLNK(a.st_mode):kind,value="link",os.readlink(p)
            elif stat.S_ISDIR(a.st_mode):kind,value="dir",""
            elif stat.S_ISREG(a.st_mode):kind,value="file",file_sha(p)
            else:need(False)
            h.update(canonical([rel,kind,value]))
        dirs.sort()
    return h.hexdigest()
def readonly_tree(root,allowed_base=None):
    # Root owns all regular files/directories. Nonroot child only reads or
    # executes. Symlinks are preserved as in old fixture, but their resolved
    # targets must remain inside this exact tree or the trusted base interpreter.
    for directory,dirs,files in os.walk(root,followlinks=False,topdown=False):
        d=Path(directory)
        for n in dirs+files:
            p=d/n;a=p.lstat()
            if stat.S_ISLNK(a.st_mode):
                need(a.st_uid==0 and a.st_gid==0)
                resolved=p.resolve(strict=True)
                need(resolved.is_relative_to(root) or allowed_base is not None and resolved.is_relative_to(allowed_base))
                # Hosted base interpreter can be group-writable. Never
                # retain that external executable link in the staged tree.
                # Only the exact running Python interpreter may be materialized;
                # every other external link is refused. Copy bytes before
                # publication and verify source identity/content stayed stable.
                if not resolved.is_relative_to(root):
                    expected=Path(sys.executable).resolve(strict=True)
                    names={"python","python"+str(sys.version_info.major),"python"+str(sys.version_info.major)+"."+str(sys.version_info.minor)}
                    need(allowed_base is not None and p.parent==root/"bin" and p.name in names and resolved==expected and resolved.is_relative_to(allowed_base))
                    a=resolved.stat();need(stat.S_ISREG(a.st_mode) and bool(a.st_mode&0o111))
                    expected_sha=file_sha(resolved)
                    p.unlink();shutil.copyfile(resolved,p);p.chmod(0o555)
                    b=resolved.stat();need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) and file_sha(resolved)==expected_sha and file_identity(p,0o555)==expected_sha)
            elif stat.S_ISREG(a.st_mode):
                need((a.st_uid,a.st_gid,a.st_nlink)==(0,0,1));p.chmod(0o555 if a.st_mode&0o111 else 0o444)
            elif stat.S_ISDIR(a.st_mode):
                need((a.st_uid,a.st_gid)==(0,0));p.chmod(0o555)
            else:need(False)
        a=d.lstat();need((a.st_uid,a.st_gid)==(0,0));d.chmod(0o555)
def write_once(path,raw,mode=0o400):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
        os.fchown(fd,0,0);os.fchmod(fd,mode)
    finally:os.close(fd)
@dataclass(frozen=True,slots=True,repr=False)
class PreparedOperatorStage:
    work:Path
    root:Path
    root_inode:tuple
    manifest_sha:str
    peer_ip:str
    db_ip:str
    private_cidr:str
    issuer_dn:str
def _expected_root(work):
    need(work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    return Path("/tmp")/(work.name+"-operator-stage")
def _launcher_source(fixture,root,root_inode,app_inode,runtime_inode,process_sha,python_sha):
    start="    with tempfile.TemporaryDirectory() as td:\n"
    end="    print(json.dumps({'outcome':outcome,'actual_root_fd_process':True}))"
    need(fixture.count(start)==fixture.count(end)==1)
    a=fixture.index(start);b=fixture.index(end,a)
    # Exact old launch implementation and fixed root input checks outside
    # this block survive byte-for-byte. Still new FD directory each call.
    body=f'''    with tempfile.TemporaryDirectory() as td:
        root=Path(td);root.chmod(0o755)
        stage=Path({str(root)!r});app=stage/'app';runtime=stage/'runtime'
        import stat
        for pth,mode,expected in ((stage,0o755,{root_inode!r}),(app,0o555,{app_inode!r}),(runtime,0o555,{runtime_inode!r})):
            a=pth.lstat();assert pth.resolve()==pth and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,mode) and (a.st_dev,a.st_ino)==expected
        assert sys.prefix!=sys.base_prefix
        process=app/'internal/runtime/customer_strategy_operator_process.py'
        assert sha256(process.read_bytes()).hexdigest()=={process_sha!r}
        assert sha256((runtime/'bin/python').read_bytes()).hexdigest()=={python_sha!r}
        outcome=launch(app,runtime/'bin/python',root,p,o['password'],o['ca'].encode(),o['cert'].encode(),o['key'].encode(),o['variant'])
'''
    return fixture[:a]+body+fixture[b:]
def _retire_root(root,expected_inode,*,prepared):
    a=root.lstat();need(root.resolve()==root and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and (a.st_dev,a.st_ino)==expected_inode and stat.S_IMODE(a.st_mode) in ((0o755,) if prepared else (0o700,0o755)))
    shutil.rmtree(root);need(not os.path.lexists(root))
def prepare_operator_stage(work,*,start_peer_ip,db_ip,private_cidr,issuer_dn):
    """Fresh exact owned source staging only; called before identity approval."""
    need(os.geteuid()==0 and sys.prefix!=sys.base_prefix and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes")
    work=Path(work);inode(work,0o700);root=_expected_root(work)
    need(not os.path.lexists(root) and not os.path.lexists(work/MANIFEST))
    # Compiler already restricts actual private endpoint, fixed DB name, role
    # and unchanged process; no secret or future permission passed here.
    process,fixture=compile_peer_operator(start_peer_ip=start_peer_ip,db_ip=db_ip,private_cidr=private_cidr,issuer_dn=issuer_dn)
    root.mkdir(mode=0o700);root_id=inode(root,0o700);complete=False
    try:
        source=ROOT/"internal";app=root/"app";app.mkdir(mode=0o700)
        runtime=root/"runtime";venv=Path(sys.prefix).resolve()
        source_sha=tree_sha(source,ignore_cache=True);venv_sha=tree_sha(venv)
        shutil.copytree(source,app/"internal",symlinks=True,ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(venv,runtime,symlinks=True)
        need(tree_sha(app/"internal")==source_sha and tree_sha(runtime)==venv_sha)
        private_process=app/"internal/runtime/customer_strategy_operator_process.py";need(private_process.read_bytes()==(source/"runtime/customer_strategy_operator_process.py").read_bytes())
        private_process.write_text(process,encoding="utf-8")
        readonly_tree(app);readonly_tree(runtime,Path(sys.base_prefix).resolve())
        app_id=inode(app,0o555);runtime_id=inode(runtime,0o555);process_sha=file_identity(private_process,0o444)
        python_sha=file_sha(runtime/"bin/python")
        stage_tree_sha=digest(canonical([tree_sha(app),tree_sha(runtime)]))
        launcher_source=_launcher_source(fixture,root,root_id,app_id,runtime_id,process_sha,python_sha)
        compile(launcher_source,"<private-prestaged-root-operator>","exec")
        write_once(root/"launch.py",launcher_source.encode("utf-8"))
        manifest=dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_PRESTAGED_OPERATOR_SOURCE_V1",work=str(work),root_inode=list(root_id),app_inode=list(app_id),runtime_inode=list(runtime_id),source_sha=source_sha,venv_sha=venv_sha,tree_sha=stage_tree_sha,process_sha=process_sha,python_sha=python_sha,launcher_sha=file_identity(root/"launch.py",0o400),peer_ip=start_peer_ip,db_ip=db_ip,private_cidr=private_cidr,issuer_dn=issuer_dn)
        raw=canonical(manifest);write_once(work/MANIFEST,raw)
        root.chmod(0o755)
        stage=PreparedOperatorStage(work,root,root_id,digest(raw),start_peer_ip,db_ip,private_cidr,issuer_dn)
        need(verify_prepared_operator_stage(stage,work=work,start_peer_ip=start_peer_ip,db_ip=db_ip,private_cidr=private_cidr,issuer_dn=issuer_dn,full=True)==root/"launch.py")
        complete=True;return stage
    finally:
        if not complete:_retire_root(root,root_id,prepared=False)
def verify_prepared_operator_stage(stage,*,work,start_peer_ip,db_ip,private_cidr,issuer_dn,full=False):
    """Read protected immutable proof; no permission or time is created."""
    need(type(stage) is PreparedOperatorStage and type(full) is bool and stage.work==work and stage.root==_expected_root(work) and (stage.peer_ip,stage.db_ip,stage.private_cidr,stage.issuer_dn)==(start_peer_ip,db_ip,private_cidr,issuer_dn))
    inode(work,0o700);need(inode(stage.root,0o755)==stage.root_inode)
    path=work/MANIFEST;need(file_identity(path,0o400)==stage.manifest_sha)
    raw=path.read_bytes();need(0<len(raw)<=4096 and digest(raw)==stage.manifest_sha);v=json.loads(raw)
    need(raw==canonical(v) and set(v)=={"purpose","work","root_inode","app_inode","runtime_inode","source_sha","venv_sha","tree_sha","process_sha","python_sha","launcher_sha","peer_ip","db_ip","private_cidr","issuer_dn"} and v["purpose"]=="SMARTON_CURRENT115_PRODUCT_TEST_PRESTAGED_OPERATOR_SOURCE_V1" and v["work"]==str(work) and tuple(v["root_inode"])==stage.root_inode and (v["peer_ip"],v["db_ip"],v["private_cidr"],v["issuer_dn"])==(start_peer_ip,db_ip,private_cidr,issuer_dn))
    app=stage.root/"app";runtime=stage.root/"runtime";launcher=stage.root/"launch.py"
    need(inode(app,0o555)==tuple(v["app_inode"]) and inode(runtime,0o555)==tuple(v["runtime_inode"]) and file_identity(app/"internal/runtime/customer_strategy_operator_process.py",0o444)==v["process_sha"] and file_identity(launcher,0o400)==v["launcher_sha"])
    python=runtime/"bin/python";target=python.resolve(strict=True);need(target.is_relative_to(runtime) and file_identity(target,0o555)==v["python_sha"])
    if full:need(digest(canonical([tree_sha(app),tree_sha(runtime)]))==v["tree_sha"])
    return launcher
def retire_operator_stage(stage):
    need(type(stage) is PreparedOperatorStage and stage.root==_expected_root(stage.work))
    _retire_root(stage.root,stage.root_inode,prepared=True)
    return True
