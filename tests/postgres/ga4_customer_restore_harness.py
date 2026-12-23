"""Explicit proposed 020 fixture-only restore; never production or provider calls."""
from profile_restore_harness import main
if __name__=='__main__': main(ga4_proposal=True)
