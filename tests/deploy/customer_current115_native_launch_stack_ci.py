"""Separate launch-only fixture through exact accepted native stack."""
from pathlib import Path
from hashlib import sha1
import os
root=Path(__file__).resolve().parents[2]
src=root/"tests/deploy/customer_current115_native_stack_ci.py"
assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_ONLY")=="yes"
raw=src.read_bytes();assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="a47f2ae0bd2615c3345e9e25dfec3c24daeefc75"
code=raw.decode()
old="from customer_current115_native_prospective_manifest_ci import bridge as prospective_bridge"
new="from customer_current115_native_prospective_launch_ci import bridge as prospective_bridge"
assert code.count(old)==1
exec(compile(code.replace(old,new,1),str(src),"exec"),{"__file__":str(src),"__name__":"__main__"})
