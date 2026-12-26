import sys
sys.path.insert(0,"/app")
from internal.runtime.current115_product_test_native_app import serve_private
if __name__=="__main__":
    try:
        if len(sys.argv)!=3:raise ValueError()
        serve_private(expected_approval_sha=sys.argv[1],expected_key_policy_sha=sys.argv[2])
    except Exception:raise SystemExit(78)
