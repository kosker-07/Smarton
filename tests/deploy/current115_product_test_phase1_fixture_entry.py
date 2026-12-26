"""Fixed phase1-only private supervisor entry; no phase2 route."""
import sys
from tests.deploy.current115_product_test_continued_supervisor import main_phase1
from tests.deploy.current115_product_test_phase1_handoff import gate,need
if __name__=="__main__":
    try:
        need(len(sys.argv)==1)
        gate()
        main_phase1()
    except Exception:
        print("PRODUCT_TEST_PHASE1_SUPERVISOR_HOLD",flush=True)
        raise SystemExit(78)
