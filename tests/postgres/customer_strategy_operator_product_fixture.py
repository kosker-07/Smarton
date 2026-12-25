"""Explicit disposable DB name so the actual process cannot use an alternate production hostname or database."""
import os
import w07_service_harness as pg
if __name__=='__main__':
    assert os.environ.get('STRATEGY_OPERATOR_CASE')=='yes' and os.environ.get('GITHUB_ACTIONS')=='true'
    pg.DB='smarton'
    original=pg.connect
    def connect(user,password,db=None,autocommit=False):return original(user,password,db=pg.DB if db is None else db,autocommit=autocommit)
    pg.connect=connect
    from full_chain_055_harness import main
    main()
