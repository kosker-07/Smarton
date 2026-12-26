import sys
sys.path.insert(0,"/app")
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import serve_private
if __name__=="__main__":
    try:
        if len(sys.argv)!=3:raise ValueError()
        serve_private(expected_identity_public_sha=sys.argv[1],expected_identity_instruction_sha=sys.argv[2])
    except Exception:raise SystemExit(78)
