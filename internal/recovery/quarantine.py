"""Explicit restricted recovery operator authority, never automatic startup."""
from contextlib import closing

class RecoveryUnavailable(RuntimeError):
    """Fixed code; no identity, row, digest or DB diagnostics."""

class RecoveryQuarantine:
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database) is not str or not 1<=len(expected_database)<=63:
            raise ValueError("recovery_configuration")
        self._connections=connections
        self._database=expected_database

    def quarantine(self):
        """Caller is the explicitly authorized trusted recovery operator only.

        Returns committed quarantine acknowledgment, including idempotent
        already-quarantined state. Never reopens or outputs per-user data.
        """
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='5s'")
                    db.execute("SET LOCAL statement_timeout='30s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,
                        pg_my_temp_schema()=0,nullif(current_setting('smarton.tenant',true),''),
                        nullif(current_setting('smarton.session_digest',true),''),
                        NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                        AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,"recovery_operator","recovery_operator",True,None,None,True,True):
                        raise ValueError("connection")
                    result=db.execute("SELECT snapshot_v1.quarantine_restored_database()").fetchone()
                    if result!=(True,) or type(result[0]) is not bool:raise ValueError("recovery")
            return True
        except Exception:
            raise RecoveryUnavailable("recovery quarantine unconfirmed") from None
