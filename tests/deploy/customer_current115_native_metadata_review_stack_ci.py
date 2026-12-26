"""Separate fresh native metadata reviewer-only actual stack entry.
Source-review candidate; no activation until independently accepted profile.
"""
from pathlib import Path
from hashlib import sha1
from current115_native_reviewer_e2e_host import require_reviewed_e2e
ROOT=Path(__file__).resolve().parents[2]
def main():
    require_reviewed_e2e()
    src=ROOT/"tests/deploy/customer_current115_native_stack_ci.py"
    raw=src.read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="a47f2ae0bd2615c3345e9e25dfec3c24daeefc75"
    code=raw.decode()
    old="from customer_current115_native_prospective_manifest_ci import bridge as prospective_bridge"
    new="from customer_current115_native_metadata_review_e2e_ci import bridge as prospective_bridge"
    assert code.count(old)==1
    exec(compile(code.replace(old,new,1),str(src),"exec"),{"__file__":str(src),"__name__":"__main__"})
if __name__=="__main__":main()
