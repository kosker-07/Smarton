"""Dedicated synthetic preliminary identity-only launcher; default HOLD."""
import sys
from tests.deploy.current115_product_test_continued_fixture_launcher import launch_identity_preliminary_once,need
if __name__=="__main__":
    try:
        need(len(sys.argv)==1)
        launch_identity_preliminary_once()
    except Exception:
        print("EXPLICIT_IDENTITY_PRELIMINARY_FIXTURE_LAUNCHER_HOLD",file=sys.stderr,flush=True)
        raise SystemExit(78)
