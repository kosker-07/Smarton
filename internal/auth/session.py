"""Server-only PostgreSQL session adapter; no IdP or raw-token persistence."""
from contextlib import contextmanager, closing
from dataclasses import dataclass
from hashlib import sha256
import re
import secrets

from internal.contracts.service import Context

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


def _digest(token):
    return sha256(token.encode("ascii")).digest() if type(token) is str and _TOKEN.fullmatch(token) else None


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedIdentity:
    """Construct ONLY from trusted verified server-side authentication.

    Not a request DTO, and not proof by itself; caller owns IdP validation.
    """
    tenant: str
    subject: str
    mfa: bool

    def __post_init__(self):
        if type(self.mfa) is not bool or not all(type(v) is str and v.strip() and "\x00" not in v
                                                for v in (self.tenant, self.subject)):
            raise ValueError("invalid identity")


class SessionUnavailable(RuntimeError):
    """Fixed message, no driver diagnostic/caller token."""


class PostgresSessionAuthority:
    def __init__(self, resolver, issuer, revoker, *, expected_database):
        if type(expected_database) is not str or not expected_database or "\x00" in expected_database:
            raise ValueError("invalid database")
        self._database = expected_database
        self._connections = dict(session_resolver=resolver, session_issuer=issuer, session_revoker=revoker)

    @contextmanager
    def _transaction(self, role, tenant=None):
        try:
            with closing(self._connections[role]()) as db:
                if db.autocommit is not False or db.info.transaction_status.name != "IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path = pg_catalog, pg_temp")
                    db.execute("SET LOCAL lock_timeout = '3s'")
                    db.execute("SET LOCAL statement_timeout = '5s'")
                    row = db.execute("""SELECT current_database(),current_user,session_user,current_setting('transaction_isolation'),
                        current_setting('transaction_read_only'),pg_catalog.pg_my_temp_schema()=0,
                        nullif(current_setting('smarton.tenant',true),''),
                        nullif(current_setting('smarton.session_digest',true),''),
                        NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                        AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row != (self._database,role,role,"read committed","off",True,None,None,True,True):
                        raise ValueError("connection")
                    if tenant is not None:
                        if db.execute("SELECT pg_catalog.set_config('smarton.tenant',%s,true)",(tenant,)).fetchone() != (tenant,):
                            raise ValueError("connection")
                    yield db
        except Exception:
            raise SessionUnavailable("session authority unavailable") from None

    def verify(self, token):
        digest = _digest(token)
        return self.verify_digest(digest)

    def verify_digest(self,digest):
        """Trusted server-only digest lookup; never parse digest from HTTP."""
        if type(digest) is not bytes or len(digest)!=32:return None
        with self._transaction("session_resolver") as db:
            rows = db.execute("SELECT * FROM snapshot_v1.resolve_customer_session(%s)",(digest,)).fetchall()
            if not rows:
                return None
            ((tenant,subject,mfa,can_submit),) = rows
            if not (type(tenant) is str and type(subject) is str and mfa is True and type(can_submit) is bool):
                raise ValueError("session")
            return Context(tenant,subject,mfa,can_submit)

    def issue(self, identity, ttl=900):
        if type(identity) is not VerifiedIdentity or identity.mfa is not True or type(ttl) is not int or not 1<=ttl<=900:
            return None
        token = secrets.token_urlsafe(32)
        digest = _digest(token)
        if digest is None:
            raise SessionUnavailable("session authority unavailable")
        with self._transaction("session_issuer",identity.tenant) as db:
            row = db.execute("SELECT snapshot_v1.issue_customer_session(%s,%s,%s,%s,%s)",
                             (digest,identity.tenant,identity.subject,identity.mfa,ttl)).fetchone()
            if row not in ((True,),(False,)):
                raise ValueError("session")
        return token if row == (True,) else None

    def revoke(self, identity, token):
        digest = _digest(token)
        if type(identity) is not VerifiedIdentity or identity.mfa is not True or digest is None:
            return False
        with self._transaction("session_revoker",identity.tenant) as db:
            row = db.execute("SELECT snapshot_v1.revoke_customer_session(%s,%s,%s)",
                             (digest,identity.tenant,identity.subject)).fetchone()
            if row not in ((True,),(False,)):
                raise ValueError("session")
        return row == (True,)

    def revoke_token(self, token):
        """Idempotently revoke by possession; no membership lookup or identity output.

        True acknowledges a committed revocation request for a valid digest,
        regardless of whether an active matching row was present. Uncertain DB
        failures raise SessionUnavailable; caller retains cookie for retry.
        """
        return self.revoke_digest(_digest(token))

    def revoke_digest(self,digest):
        """Trusted server-only revocation of an exact 32-byte digest."""
        if type(digest) is not bytes or len(digest)!=32:return False
        with self._transaction("session_revoker") as db:
            row=db.execute("SELECT snapshot_v1.revoke_customer_session_by_digest(%s)",(digest,)).fetchone()
            if row not in ((True,),(False,)) or type(row[0]) is not bool:raise ValueError("session")
        return row==(True,)
