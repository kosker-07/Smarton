"""Fixed root-only preliminary entry. No raw intent/credential argv."""
import re,sys
from tests.deploy.current115_product_test_continued_supervisor import main_identity_preliminary
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate,need

def exact_fd_args(argv):
    need(type(argv) is list and len(argv)==5 and argv[1]=="--intent-fd" and argv[3]=="--intent-pin-fd")
    need(all(type(argv[i]) is str and re.fullmatch(r"[1-9][0-9]{0,8}",argv[i]) is not None for i in (2,4)))
    fd,pin=int(argv[2]),int(argv[4]);need(fd>=3 and pin>=3 and fd!=pin)
    return fd,pin

if __name__=="__main__":
    try:
        gate()
        fd,pin=exact_fd_args(sys.argv)
        main_identity_preliminary(intent_fd=fd,intent_pin_fd=pin,fixture_profile="strict39")
    except Exception:
        print("PRODUCT_TEST_IDENTITY_PRELIMINARY_SUPERVISOR_HOLD",flush=True)
        raise SystemExit(78)
