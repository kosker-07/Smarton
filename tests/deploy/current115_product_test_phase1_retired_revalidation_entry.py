"""Fixed private retired phase1 evidence entry; no phase2 route."""
import sys
from tests.deploy.current115_product_test_continued_supervisor import main_two_phase_revalidation
from tests.deploy.current115_product_test_phase1_retired_revalidation import gate,need
if __name__=="__main__":
    try:
        need(len(sys.argv)==1)
        gate()
        main_two_phase_revalidation()
    except Exception:
        print("PRODUCT_TEST_RETIRED_REVALIDATION_SUPERVISOR_HOLD",flush=True)
        raise SystemExit(78)
