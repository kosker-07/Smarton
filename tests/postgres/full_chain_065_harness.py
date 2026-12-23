"""Disposable exact accepted 065 schema with real isolated 059 worker/reviewer chain."""
from full_chain_065_ledger import _guard
from full_chain_059_harness import main
if __name__=='__main__':
    _guard()
    main(release065=True)
