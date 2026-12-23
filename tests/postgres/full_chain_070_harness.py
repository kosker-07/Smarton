"""Exact disposable 068 observed catalog plus actual full combined source gate."""
from full_chain_068_fixture import guard
from full_chain_059_harness import main
if __name__=='__main__':
    guard()
    main(release068=True)
