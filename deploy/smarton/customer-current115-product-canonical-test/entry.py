import sys
sys.path.insert(0,"/app")
from internal.runtime.current115_product_test_canonical_customer import serve_private,startup_hold_line
if __name__=="__main__":
    try:
        keys=("native_sha","binding_sha","identity_sha","native_policy_sha","reviewer_policy_sha","scratch_sha","material_sha")
        if len(sys.argv)!=len(keys)+1:raise ValueError()
        serve_private(**dict(zip(keys,sys.argv[1:])))
    except Exception as exc:
        print(startup_hold_line(exc),file=sys.stderr,flush=True);raise SystemExit(78)
