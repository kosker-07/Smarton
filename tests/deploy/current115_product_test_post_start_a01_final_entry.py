"""Dormant fixed independent final entry. No deployment or actual launch."""
import os,sys
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy.current115_product_test_owner_current_signer import need

def main():
    # Root external source compiler and independent historical/live process
    # integration still absent; never start a partial final observer.
    profile.gate()
    raw=bytes([0]).join(os.fsencode(x) for x in (sys.executable,"-B",*sys.argv))+bytes([0])
    need(profile.exact_args(raw,"parent")==profile._proc(os.getpid(),"parent")[1])
    need(False)

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(78)
