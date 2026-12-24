"""Hash-only durable server authorization challenge; no HTTP or IdP calls.

Raw nonce and PKCE verifier must be retained exclusively in a trusted, secure,
short-lived server session/secret store. Do not serialize or log these objects.
"""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import base64
import hmac
import re
import secrets
from typing import Callable

_TOKEN=re.compile(r"[A-Za-z0-9_-]{43}",re.ASCII)
_PROVIDER=re.compile(r"[A-Za-z0-9_-]{1,96}",re.ASCII)
_QUERIES={
    "issue":"SELECT snapshot_v1.issue_oidc_challenge(%s,%s,%s,%s,%s,%s)",
    "claim":"SELECT snapshot_v1.claim_oidc_challenge(%s,%s,%s,%s,%s,%s)",
    "redeem":"SELECT snapshot_v1.redeem_oidc_nonce(%s,%s,%s,%s,%s)",
}

def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None

def _provider(value):
    return type(value) is str and _PROVIDER.fullmatch(value) is not None

def _digest(domain,value):
    return sha256(("smarton-oidc-"+domain+"\x00"+value).encode("ascii")).digest()

def _pkce(verifier):
    return sha256(verifier.encode("ascii")).digest()

@dataclass(frozen=True,slots=True,repr=False)
class AuthorizationChallenge:
    """Ephemeral trusted-server values; never persist these raw values in SQL."""
    state: str
    nonce: str
    pkce_verifier: str
    @property
    def code_challenge(self):
        return base64.urlsafe_b64encode(_pkce(self.pkce_verifier)).decode("ascii").rstrip("=")

@dataclass(frozen=True,slots=True,repr=False)
class ClaimedChallenge:
    """Only the successful state claimant receives the internal redeem closure."""
    expected_nonce: str
    redeem_nonce: Callable[[str],bool]

class PostgresAuthorizationChallenges:
    """Dedicated server role, exact database, fresh transaction per transition.

    provider_ref is a trusted opaque reference pinned to issuer/audience/key
    policy. browser_binding is a server-owned random binding retrieved from a
    verified server session (not a freely accepted browser/request field).
    """
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database) is not str or not expected_database:
            raise ValueError("challenge configuration")
        self._connections=connections
        self._database=expected_database

    def _call(self,operation,params):
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,
                        current_setting('transaction_isolation'),current_setting('transaction_read_only'),
                        pg_my_temp_schema()=0,
                        nullif(current_setting('smarton.tenant',true),''),
                        nullif(current_setting('smarton.session_digest',true),''),
                        NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                         AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,"oidc_challenge_runtime","oidc_challenge_runtime","read committed","off",True,None,None,True,True):
                        raise ValueError("connection")
                    answer=db.execute(_QUERIES[operation],params).fetchone()
                    if answer!=(True,) or type(answer[0]) is not bool:
                        return False
            return True # commit/connection close succeeded
        except Exception:
            return False

    def ready(self):
        """Read-only exact challenge role/catalog gate; no challenge creation."""
        signatures=("snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer)",
          "snapshot_v1.claim_oidc_challenge(bytea,bytea,bytea,bytea,bytea,bytea)",
          "snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea)")
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return False
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.session_digest',true),''),
                     NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit
                      AND NOT r.rolreplication AND r.rolcanlogin,
                     NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid),
                     has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
                     FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,"oidc_challenge_runtime","oidc_challenge_runtime",True,None,None,True,True,True):return False
                    for signature in signatures:
                        row=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,
                          pg_get_userbyid(p.proowner),p.provolatile='v' AND cardinality(p.proconfig)=1
                          AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
                          FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                        if row!=(True,True,"snapshot_owner",True):return False
                    if db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname='snapshot_v1' AND p.oid NOT IN (SELECT to_regprocedure(s)::oid FROM unnest(%s::text[]) AS s)
                          AND has_function_privilege(current_user,p.oid,'EXECUTE'))""",(list(signatures),)).fetchone()!=(True,):return False
                    if db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f') AND
                          (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
                           OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
                           OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE')
                           OR has_table_privilege(current_user,c.oid,'TRIGGER')))""").fetchone()!=(True,):return False
            return True
        except Exception:return False

    def begin(self,provider_ref,browser_binding,*,ttl=300):
        if not _provider(provider_ref) or not _token(browser_binding) or type(ttl) is not int or not 1<=ttl<=600:
            return None
        challenge=AuthorizationChallenge(*(secrets.token_urlsafe(32) for _ in range(3)))
        params=(_digest("state",challenge.state),_digest("nonce",challenge.nonce),
                _pkce(challenge.pkce_verifier),_digest("browser",browser_binding),
                _digest("provider",provider_ref),ttl)
        if self._call("issue",params) is not True:return None
        return challenge

    def claim(self,provider_ref,browser_binding,*,state,expected_nonce,pkce_verifier):
        """Consume state before token exchange. Failed/unknown callbacks never retry."""
        if not _provider(provider_ref) or not all(map(_token,(browser_binding,state,expected_nonce,pkce_verifier))):
            return None
        st,no,br,pr=(_digest("state",state),_digest("nonce",expected_nonce),
                     _digest("browser",browser_binding),_digest("provider",provider_ref))
        claim_digest=_digest("claim",secrets.token_urlsafe(32))
        if self._call("claim",(st,no,_pkce(pkce_verifier),br,pr,claim_digest)) is not True:
            return None
        def redeem(candidate):
            if not _token(candidate) or not hmac.compare_digest(candidate,expected_nonce):
                return False
            return self._call("redeem",(st,no,br,pr,claim_digest)) is True
        return ClaimedChallenge(expected_nonce,redeem)
