"""Separate default-HOLD package entry. No listener, material or credential access."""
import sys
sys.path.insert(0,"/app")
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import gate

def main():
    gate()
    # Actual independently reviewed protected identity/material loader
    # and listener remain absent; never open a socket from this package.
    raise ValueError("fresh customer auth listener HOLD")

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(78) from None
