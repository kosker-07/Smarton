"""Exact observed 069 fixture + integrated 071 review/projector and populated restore."""
from full_chain_072_fixture import guard
from full_chain_059_harness import main
if __name__=='__main__':
    guard()
    main(release072=True)
