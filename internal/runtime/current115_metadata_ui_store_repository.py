"""Fixed durable UI state/action store RPC adapter, default disabled.

Only reviewed protected reviewer service composition may supply the actual
mTLS connection. No generic SQL, raw token/CSRF storage, role grants,
provider or legacy binding. Actual SQL has its independent disabled gate.
"""
from contextlib import closing
from internal.runtime.current115_metadata_application_repository import (
    _review_identity,_private,_role_dn,_dn,_hex,REVIEW_ROLE,
)
from internal.runtime.current115_metadata_review_action import PendingAction,DENY
from internal.runtime.current115_metadata_reviewer_identity import ReviewChallenge,ReviewAction,APPROVE

_OPEN="SELECT current115_metadata_ui_v1.open_state(%s,%s,%s,%s,%s,%s)"
_LOOKUP="SELECT current115_metadata_ui_v1.lookup_state(%s)"
_CONSUME="SELECT current115_metadata_ui_v1.consume_action(%s,%s,%s,%s,%s,%s)"
_LOAD="SELECT current115_metadata_ui_v1.load_action(%s,%s,%s)"

class MetadataActionStoreUnavailable(RuntimeError):pass
def _need(v):
    if v is not True:raise ValueError("metadata UI store unavailable")

class PostgresMetadataActionStore:
    """Actual durable CAS state/action through dedicated service RPC only."""
    def __init__(self,connections,*,expected_server,client_dn,issuer_dn,enabled=False):
        _need(callable(connections) and type(enabled) is bool and _private(expected_server)
              and _role_dn(client_dn,REVIEW_ROLE) and _dn(issuer_dn))
        self._connections=connections;self._server=expected_server
        self._client_dn=client_dn;self._issuer_dn=issuer_dn;self._enabled=enabled

    def _run(self,sql,args,*,write):
        if not self._enabled:return None
        commit_started=False
        try:
            with closing(self._connections()) as db:
                try:
                    _need(db.autocommit is False and db.info.transaction_status.name=="IDLE")
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE" if write else "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    _need(_review_identity(db,self._server,self._client_dn,self._issuer_dn))
                    rows=db.execute(sql,args).fetchall()
                    _need(len(rows)==1 and len(rows[0])==1)
                    value=rows[0][0]
                    if write and value is True:
                        commit_started=True;db.commit();return True
                    db.rollback()
                    return None if write else value
                except Exception:
                    try:db.rollback()
                    except Exception:pass
                    if commit_started:raise MetadataActionStoreUnavailable("metadata UI commit unknown") from None
                    return None
        except MetadataActionStoreUnavailable:raise
        except Exception:
            if commit_started:raise MetadataActionStoreUnavailable("metadata UI commit unknown") from None
            return None

    def open_state(self,state):
        if type(state) is not PendingAction or type(state.challenge) is not ReviewChallenge:return False
        c=state.challenge
        return self._run(_OPEN,(c.nonce_sha,c.intent_sha,c.reviewer_actor,state.state_sha,state.csrf_sha,state.expires_at),write=True) is True

    def lookup_state(self,state_sha):
        if not _hex(state_sha,64):return None
        value=self._run(_LOOKUP,(state_sha,),write=False)
        try:
            _need(type(value) is dict and set(value)=={"state_sha","csrf_sha","expires_at","challenge"} and value["state_sha"]==state_sha and _hex(value["csrf_sha"],64))
            c=value["challenge"];_need(type(c) is dict and set(c)=={"tenant","customer_subject","reviewer_actor","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","broker_actor","intent_sha","nonce_sha","identity_policy_sha","expires_at"})
            challenge=ReviewChallenge(*(c[k] for k in ("tenant","customer_subject","reviewer_actor","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","broker_actor","intent_sha","nonce_sha","identity_policy_sha","expires_at")))
            return PendingAction(state_sha,value["csrf_sha"],challenge,value["expires_at"])
        except (ValueError,TypeError,KeyError):return None

    def consume_and_record(self,state,action):
        if type(state) is not PendingAction or type(action) is not ReviewAction:return False
        c=state.challenge
        if (action.tenant,action.actor,action.intent_sha,action.nonce_sha,action.policy_sha,action.choice,action.expires_at)!=(
            c.tenant,c.reviewer_actor,c.intent_sha,c.nonce_sha,c.identity_policy_sha,APPROVE,state.expires_at):return False
        return self._run(_CONSUME,(state.state_sha,state.csrf_sha,c.reviewer_actor,APPROVE,action.action_sha,action.expires_at),write=True) is True

    def consume_denial(self,state):
        if type(state) is not PendingAction:return False
        return self._run(_CONSUME,(state.state_sha,state.csrf_sha,state.challenge.reviewer_actor,DENY,None,state.expires_at),write=True) is True

    def load_action(self,challenge):
        if type(challenge) is not ReviewChallenge:return None
        value=self._run(_LOAD,(challenge.nonce_sha,challenge.intent_sha,challenge.reviewer_actor),write=False)
        try:
            _need(type(value) is dict and set(value)=={"tenant","actor","intent_sha","nonce_sha","policy_sha","choice","expires_at","action_sha"})
            return ReviewAction(*(value[k] for k in ("tenant","actor","intent_sha","nonce_sha","policy_sha","choice","expires_at","action_sha")))
        except (ValueError,TypeError,KeyError):return None
