"""Operator-only fenced restore. Never called by application startup.

Order: fence the source, create the target closed to every connection, remove
CONNECT from every role, restore, let only recovery_operator connect, quarantine,
confirm. There is deliberately no function that opens a restored database again.
"""
from contextlib import closing
from psycopg import sql

OPERATOR='recovery_operator'

class FenceError(RuntimeError):
    """Fixed codes only; no row, identity or connection details."""

def fence_violations(db,database,allowed=()):
    """Login roles that could connect, and other open sessions."""
    roles=[r[0] for r in db.execute("""SELECT rolname FROM pg_catalog.pg_roles WHERE rolcanlogin AND NOT rolsuper
        AND has_database_privilege(oid,%s,'CONNECT') ORDER BY 1""",(database,)).fetchall() if r[0] not in allowed]
    sessions=[r[0] for r in db.execute("""SELECT a.usename FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_roles r ON r.oid=a.usesysid
        WHERE a.datname=%s AND a.pid<>pg_backend_pid() AND NOT r.rolsuper ORDER BY 1""",(database,)).fetchall()]
    return roles,sessions

def _close(db,database):
    grantees=db.execute("""SELECT DISTINCT r.rolname FROM pg_catalog.pg_database d
        CROSS JOIN LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) x
        JOIN pg_catalog.pg_roles r ON r.oid=x.grantee WHERE d.datname=%s""",(database,)).fetchall()
    db.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM PUBLIC').format(sql.Identifier(database)))
    for (role,) in grantees:
        db.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM {}').format(sql.Identifier(database),sql.Identifier(role)))

def fence_source(admin,database):
    """Stop the original from sending: no new connections, end the current ones."""
    with closing(admin('postgres')) as db:
        _close(db,database)
        db.execute("""SELECT pg_terminate_backend(a.pid,5000) FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_roles r ON r.oid=a.usesysid
            WHERE a.datname=%s AND a.pid<>pg_backend_pid() AND NOT r.rolsuper""",(database,)).fetchall()
        if fence_violations(db,database)!=([],[]):raise FenceError('source fence unconfirmed')
    return True

def fenced_restore(admin,database,owner,restore,quarantine):
    """admin(dbname) opens an autocommit operator connection. restore() loads the
    archive. quarantine() is RecoveryQuarantine.quarantine on this database."""
    name=sql.Identifier(database)
    with closing(admin('postgres')) as db:
        if db.execute('SELECT count(*) FROM pg_catalog.pg_database WHERE datname=%s',(database,)).fetchone()!=(0,):raise FenceError('target exists')
        # Closed from its first moment: PUBLIC normally receives CONNECT on creation.
        db.execute(sql.SQL('CREATE DATABASE {} OWNER {} ALLOW_CONNECTIONS false').format(name,sql.Identifier(owner)))
        _close(db,database)
        if fence_violations(db,database)!=([],[]):raise FenceError('target fence unconfirmed')
        db.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(name))
        restore()
        if fence_violations(db,database)!=([],[]):raise FenceError('target fence changed by restore')
        db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(name,sql.Identifier(OPERATOR)))
        if quarantine() is not True or fence_violations(db,database,(OPERATOR,))!=([],[]):raise FenceError('quarantine unconfirmed')
    with closing(admin(database)) as db:
        if db.execute("""SELECT (SELECT state FROM snapshot_v1.recovery_control),
            (SELECT count(*) FROM snapshot_v1.customer_session WHERE revoked_at IS NULL),
            (SELECT count(*) FROM owner_password_v1.active_session WHERE digest IS NOT NULL)""").fetchone()!=('QUARANTINED',0,0):raise FenceError('quarantine unconfirmed')
    return True
