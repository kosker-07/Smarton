"""Separate default-HOLD fixed auth-only entry; no arbitrary caller arguments."""
import sys,re
sys.path.insert(0,"/app")
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import serve_private
if __name__=="__main__":
    try:
        if len(sys.argv)!=3 or not all(re.fullmatch(r"[a-f0-9]{64}",x) for x in sys.argv[1:]):raise ValueError()
        serve_private(scope_sha=sys.argv[1],public_sha=sys.argv[2])
    except Exception:raise SystemExit(78) from None
