"""Read-only final recipe manifest compiler for a separate reviewed source graph.

No gate is activated, no key generated/signed, no provider or deployment.
The caller's independently reviewed source commit/tree must exactly match
the Git object and the checked-out fixed source files. The output is public
hash metadata, not final intent or authority.
"""
from pathlib import Path
import os,re,stat,subprocess
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy.current115_product_test_owner_current_signer import need

def _sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{40}",value) is not None

def _tree_line(raw,path):
    need(type(raw) is bytes and type(path) is str and path in profile.RECIPE_SOURCES)
    fields=raw.split(b"\t")
    need(len(fields)==2 and fields[1]==path.encode("ascii")+b"\n")
    head=fields[0].split(b" ")
    need(len(head)==3 and head[0]==b"100644" and head[1]==b"blob" and re.fullmatch(rb"[a-f0-9]{40}",head[2]) is not None)
    return head[2].decode("ascii")

def _git(root,*args):
    # Local fixed git object lookup only, no remote, shell or arbitrary command.
    p=subprocess.run(["git","-C",str(root),*args],check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/tmp","LC_ALL":"C","GIT_OPTIONAL_LOCKS":"0","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"})
    return p.stdout

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _file_blob(root,path):
    need(type(path) is str and path in profile.RECIPE_SOURCES)
    p=root/path;need(p.resolve(strict=True)==p and p.is_file())
    a=p.lstat();need(stat.S_ISREG(a.st_mode) and 0<a.st_size<=2_000_000)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        b=os.fstat(fd);raw=os.pread(fd,a.st_size+1,0);c=os.fstat(fd)
        need(_identity(a)==_identity(b)==_identity(c)==_identity(p.lstat()) and len(raw)==a.st_size)
        return profile.git_blob_sha(raw),_identity(a)
    finally:os.close(fd)

def _wrapper_diff(raw,source_commit):
    need(_sha(source_commit) and type(raw) is bytes)
    path=".github/workflows/roky-a01-recipe-"+source_commit[:8]+".yml"
    need(raw==b"A"+bytes([0])+path.encode("ascii")+bytes([0]))
    return path

def compile_public_manifest(*,source_commit,source_tree):
    """Exact fixed source files; compiler's output cannot authorize a launch."""
    need(_sha(source_commit) and _sha(source_tree))
    root=profile.ROOT;need(type(root) is PosixPathType() and root.is_absolute() and root.resolve(strict=True)==root)
    need(_git(root,"rev-parse","--verify",source_commit+"^{commit}")==source_commit.encode("ascii")+b"\n")
    need(_git(root,"rev-parse","--verify",source_commit+"^{tree}")==source_tree.encode("ascii")+b"\n")
    head=_git(root,"rev-parse","--verify","HEAD").decode("ascii").strip();need(_sha(head))
    # A one-commit CI wrapper may add only its workflow, never change recipe files.
    if head!=source_commit:
        need(_git(root,"rev-parse","--verify","HEAD^")==source_commit.encode("ascii")+b"\n")
        _wrapper_diff(_git(root,"diff-tree","--no-commit-id","--name-status","-r","-z",source_commit,head),source_commit)
    pins=[];identities={}
    for path in sorted(profile.RECIPE_SOURCES):
        expected=_tree_line(_git(root,"ls-tree",source_commit,"--",path),path)
        actual,identity=_file_blob(root,path);need(actual==expected)
        pins.append((path,expected));identities[path]=identity
    need(_git(root,"rev-parse","--verify","HEAD").decode("ascii").strip()==head)
    # Recheck byte identity and source commit tree before returning public metadata.
    for path,expected in pins:need(_file_blob(root,path)==(expected,identities[path]))
    need(_git(root,"rev-parse","--verify",source_commit+"^{tree}")==source_tree.encode("ascii")+b"\n")
    raw=profile.canonical([list(x) for x in pins])
    parsed,commitment=profile.parse_source_manifest(raw);need(parsed==tuple(pins))
    return raw,commitment

def PosixPathType():
    return type(Path("/"))
