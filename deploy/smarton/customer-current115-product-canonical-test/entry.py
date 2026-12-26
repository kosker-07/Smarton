import sys
sys.path.insert(0,"/app")
from internal.runtime.current115_product_test_canonical_customer import serve_private
if __name__=="__main__":
    try:
        keys=("native_sha","binding_sha","identity_sha","native_policy_sha","reviewer_policy_sha","scratch_sha","material_sha")
        if len(sys.argv)!=len(keys)+1:raise ValueError()
        serve_private(**dict(zip(keys,sys.argv[1:])))
    except Exception:raise SystemExit(78)
