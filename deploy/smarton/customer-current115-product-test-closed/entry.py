#!/usr/bin/env python3
"""Closed package entry: never starts a server or returns success/readiness."""
import json,sys
sys.path.insert(0,"/app")
from internal.runtime.current115_product_test_profile import read_protected_profile
def main(argv):
    report={"state":"HOLD_PRODUCT_TEST_NO_AUTHORITY","testOnly":True,"profileValidated":False,"production":False,"receiptAuthorized":False,"executionAuthorized":False,"databaseConnected":False,"providerCalls":0}
    if len(argv)==2 and argv[0]=="check-profile":
        try:
            result=read_protected_profile(argv[1]);report["profileValidated"]=result.profile_validated
        except Exception:pass
    print(json.dumps(report,sort_keys=True))
    return 78
if __name__=="__main__":raise SystemExit(main(sys.argv[1:]))
