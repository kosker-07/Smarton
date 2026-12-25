"""Separate one-shot verified GA4 consent operator. Never a collection permit.

A consent-specific, explicitly vetted OIDC client must sign an exact
scope-specific human approval claim after displaying the proposed action.
Regular customer login is insufficient. This module never issues a
customer session, Context, Google credential, provider request or receipt.
"""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import os
import re
import secrets
from urllib.parse import urlencode
from cryptography.hazmat.primitives.serialization import load_pem_public_key, Encoding, PublicFormat
from internal.auth.oidc_callback import ExchangeRequest, ExchangeResult
from internal.auth.oidc_challenge import AuthorizationChallenge, _token
from internal.auth.oidc_identity import OIDCIdentityVerifier, SubjectBinding, _object
from internal.auth.session import VerifiedIdentity
from internal.runtime.public_oidc import ProviderPolicy, PinnedTokenExchange
from internal.runtime.ga4_core_preflight import _mount_file, _json, _PINS as PREFLIGHT_PINS

ROLE="ga4_core_consent_operator"
HOST="smarton-customer-db.railway.internal"
ISSUER="https://identity.smarton.4you-tech.com/realms/smarton-ga4-consent"
CLIENT="smarton-ga4-consent"
REDIRECT="https://consent.smarton.4you-tech.com/ga4/callback"
PURPOSE="ga4:read:sessions"
STATUS="VERIFIED_DELEGATION_EXECUTION_HOLD"
PEER="snapshot_v1.ga4_core_consent_peer()"
TRANSITION="snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea)"
PINS={
    "snapshot_v1.ga4_core_consent_peer()": ("6d6393bc72a97393a6f3485c34fc15d58ccf5418c7ebdbea17908edf182acd57", True, "s"),
    "snapshot_v1.ga4_core_consent_acl()": ("faa21265fbd1aa697e1abda0a03d6f79ff00e66cad46990c3957fa7923ab8e40", False, "s"),
    "snapshot_v1.ga4_core_consent_bound(bytea)": ("927e2c91477dbf3d086415040c9fb53dba955572c0085d6630d6c2328d933b4b", False, "v"),
    "snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea)": ("6be6a4ca5ba8f4954cc654fa9582d25c3a90a46e19d84953bb095e3beaab0e82", True, "v"),
}
PINS.update({k:v for k,v in PREFLIGHT_PINS.items() if "preflight_current(" in k})
_MOUNTS={"dsn":"ga4-consent-dsn","ca":"ga4-consent-db-ca.pem","cert":"ga4-consent.crt","key":"ga4-consent.key"}

def _dump(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def _label(v):
    return type(v) is str and 0<len(v)<=256 and bool(v.strip()) and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in v)

def _digest(v):
    return type(v) is bytes and len(v)==32

def _policy_pin(policy,tenant,subject):
    if (type(policy) is not ProviderPolicy or policy.provider_ref!=CLIENT or policy.client_id!=CLIENT
        or policy.issuer!=ISSUER or policy.authorization_endpoint!=ISSUER+"/protocol/openid-connect/auth"
        or policy.token_endpoint!=ISSUER+"/protocol/openid-connect/token"
        or policy.jwks_endpoint!=ISSUER+"/protocol/openid-connect/certs"
        or not _label(tenant) or not _label(subject) or len(policy.bindings)!=1
        or next(iter(policy.bindings.values()))!=SubjectBinding(tenant,subject)):
        raise ValueError("independent consent policy unavailable")
    keys={kid:sha256(k.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).hexdigest() for kid,k in policy.keys.items()}
    return sha256(_dump(["ga4-consent-oidc-v1",policy.issuer,policy.authorization_endpoint,policy.token_endpoint,
       policy.jwks_endpoint,policy.client_id,policy.provider_ref,REDIRECT,PURPOSE,keys,
       {k:[v.tenant,v.subject] for k,v in policy.bindings.items()},sorted(policy.mfa_acr),tenant,subject])).digest()

def action_digest(scope,generation,peer,policy,tenant,subject):
    if not all(map(_digest,(scope,peer,policy))) or type(generation) is not int or not 1<=generation<=2**53-1 or not _label(tenant) or not _label(subject):
        raise ValueError("consent scope")
    return sha256(("ga4-core-readonly-consent-v1:"+scope.hex()+":"+str(generation)+":"+peer.hex()+":"+policy.hex()+":"+tenant.encode("utf-8").hex()+":"+subject.encode("utf-8").hex()).encode("ascii")).digest()

def _hash(value):
    return sha256(value.encode("ascii")).digest()

@dataclass(frozen=True,repr=False,slots=True)
class PendingConsent:
    """Private in-memory callback binding; never serialize raw verifier."""
    action: bytes
    state: str
    nonce: str
    verifier: str
    @property
    def challenge(self):
        return AuthorizationChallenge(self.state,self.nonce,self.verifier).code_challenge

@dataclass(frozen=True,repr=False,slots=True)
class VerifiedConsentMetadata:
    action_sha256: bytes
    state_sha256: bytes
    token_sha256: bytes
    status: str = STATUS
    execution_authorized: bool = False

class GA4ConsentDB:
    """Exact separate operator role, current challenge transitions only."""
    def __init__(self,factory,*,database,peer,action):
        if not callable(factory) or type(database) is not str or not database or not all(map(_digest,(peer,action))):
            raise ValueError("consent operator database")
        self._factory,self.database,self.peer,self.action=factory,database,peer,action

    def _attest(self,c):
        row=c.execute("""SELECT current_database(),current_user,session_user,
          current_setting('transaction_isolation'),current_setting('transaction_read_only'),
          pg_my_temp_schema()=0,NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND r.rolcanlogin,
          NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
          snapshot_v1.ga4_core_consent_peer()
          FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
        if row!=(self.database,ROLE,ROLE,"read committed","off",True,True,True,self.peer):
            raise ValueError("consent peer")
        for sig,(body,definer,volatility) in PINS.items():
            pin=c.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile::text,
             pg_get_userbyid(p.proowner),cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
             has_function_privilege(current_user,p.oid,'EXECUTE'),
             NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
              WHERE a.grantee<>p.proowner AND NOT (a.grantee=(SELECT oid FROM pg_roles WHERE rolname=current_user) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
             FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
            if pin!=(body,definer,volatility,"snapshot_owner",True,sig in (PEER,TRANSITION),True):
                raise ValueError("consent routine attestation")

    def transition(self,op,pending,token_digest=None):
        if (type(pending) is not PendingConsent or not hmac.compare_digest(pending.action,self.action)
            or not all(_token(x) for x in (pending.state,pending.nonce,pending.verifier))
            or op not in ("issue","claim","verify") or (op=="verify")!=_digest(token_digest)
            or (op!="verify" and token_digest is not None)):
            return False
        try:
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    return False
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    self._attest(db)
                    result=db.execute("SELECT snapshot_v1.ga4_core_consent_transition(%s,%s,%s,%s,%s,%s)",
                        (self.action,op,_hash(pending.state),_hash(pending.nonce),_hash(pending.verifier),token_digest)).fetchone()
                    if result!=(True,):
                        return False
            return True  # Commit succeeded; unknown never retries.
        except Exception:
            return False

class GA4ConsentOperator:
    """Server-only approval ceremony. The reviewed exact UI/IdP is a prerequisite.

    The returned start URL may be provided only through a trusted HTTPS
    consent surface after showing the action. Caller holds PendingConsent
    in protected ephemeral memory; no HTTP state or session endpoint here.
    """
    def __init__(self,policy,exchange,database,*,scope,generation,tenant,subject):
        if type(exchange) is not PinnedTokenExchange or type(database) is not GA4ConsentDB:
            raise ValueError("consent operator configuration")
        pin=_policy_pin(policy,tenant,subject)
        self.action=action_digest(scope,generation,database.peer,pin,tenant,subject)
        if database.action!=self.action or (exchange._endpoint,exchange._client_id,exchange._provider)!=(policy.token_endpoint,CLIENT,CLIENT):
            raise ValueError("consent operator binding")
        self._policy,self._exchange,self._db=policy,exchange,database
        self._tenant,self._subject,self._pin=tenant,subject,pin

    def begin(self):
        if _policy_pin(self._policy,self._tenant,self._subject)!=self._pin:return None
        pending=PendingConsent(self.action,*(secrets.token_urlsafe(32) for _ in range(3)))
        if not self._db.transition("issue",pending):return None
        url=self._policy.authorization_endpoint+"?"+urlencode({
            "response_type":"code","client_id":CLIENT,"redirect_uri":REDIRECT,
            "scope":"openid smarton_ga4_consent","state":pending.state,"nonce":pending.nonce,
            "code_challenge":pending.challenge,"code_challenge_method":"S256",
            "prompt":"consent","smarton_action_sha256":pending.action.hex()
        })
        return pending,url

    def complete(self,pending,*,state,code):
        try:
            if _policy_pin(self._policy,self._tenant,self._subject)!=self._pin:return None
            if (type(pending) is not PendingConsent or pending.action!=self.action or not _token(state)
                or not hmac.compare_digest(state,pending.state) or type(code) is not str or not re.fullmatch(r"[!-~]{1,2048}",code)):
                return None
            if not self._db.transition("claim",pending):return None
            result=self._exchange(ExchangeRequest(CLIENT,code,pending.verifier,REDIRECT))
            if type(result) is not ExchangeResult or type(result.id_token) is not str or not 1<=len(result.id_token)<=16384:
                return None
            raw=_object(result.id_token.split(".")[1])
            # Require the consent-specific signed claim beyond generic MFA.
            # The following exact raw payload is subsequently signature and
            # claim-verified by OIDCIdentityVerifier before durable completion.
            if raw.get("smarton_ga4_consent")!={"decision":"approve","actionSha256":self.action.hex(),"purpose":PURPOSE}:
                return None
            if self._policy.bindings.get(raw.get("sub"))!=SubjectBinding(self._tenant,self._subject):
                return None
            token_digest=_hash(result.id_token)
            def redeem(nonce):
                return hmac.compare_digest(nonce,pending.nonce) and self._db.transition("verify",pending,token_digest)
            identity=OIDCIdentityVerifier(issuer=self._policy.issuer,audience=CLIENT,keys=self._policy.keys,
                bindings=self._policy.bindings,mfa_acr=self._policy.mfa_acr,redeem_nonce=redeem).verify(result.id_token,expected_nonce=pending.nonce)
            if type(identity) is not VerifiedIdentity or not identity.mfa or (identity.tenant,identity.subject)!=(self._tenant,self._subject):
                return None
            return VerifiedConsentMetadata(self.action,_hash(pending.state),token_digest)
        except Exception:return None

def _fixed_dsn(database,parse):
    d=parse(_mount_file(_MOUNTS["dsn"],4096,return_data=True))
    mandatory={"host","port","dbname","user","password","sslmode","sslrootcert","sslcert","sslkey","connect_timeout"}
    if (type(d) is not dict or set(d)!=mandatory or d["host"]!=HOST or d["port"]!="5432"
        or d["dbname"]!=database or d["user"]!=ROLE or d["sslmode"]!="verify-full" or d["connect_timeout"] not in ("2","3","4","5")
        or type(d["password"]) is not str or not 1<=len(d["password"])<=1024 or "\0" in d["password"]
        or any(d[k]!="/run/secrets/"+_MOUNTS[f] for k,f in (("sslrootcert","ca"),("sslcert","cert"),("sslkey","key")))):
        raise ValueError("consent DSN unavailable")
    for f in ("ca","cert","key"):_mount_file(_MOUNTS[f],65536,return_data=False)
    return d

def load_operator():
    """Fixed nonroot protected startup, no dynamic URLs or provider credentials."""
    if os.environ.get("SMARTON_GA4_CONSENT_ENABLE","0")=="0":return None
    if (os.environ.get("SMARTON_GA4_CONSENT_ENABLE")!="1" or os.geteuid()==0 or
        any(k.startswith(("PG","OPENAI_","DEEPSEEK_","GOOGLE_","HIGGSFIELD_","SSL_CERT")) for k in os.environ)
        or any(k.startswith("SMARTON_") and k not in ("SMARTON_GA4_CONSENT_ENABLE","SMARTON_DATABASE") for k in os.environ)):
        raise ValueError("consent configuration unavailable")
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    database=os.environ.get("SMARTON_DATABASE")
    if not database or not re.fullmatch(r"smarton(?:_w07_service)?",database):raise ValueError("consent database")
    cfg=_json(_mount_file("ga4-consent-config.json",4096,return_data=True))
    if type(cfg) is not dict or set(cfg)!={"scopeSha256","peerSha256","reviewGeneration","tenant","subject"}:raise ValueError("consent configuration")
    def digest(key):
        if type(cfg[key]) is not str or not re.fullmatch(r"[a-f0-9]{64}",cfg[key]):raise ValueError("consent configuration")
        return bytes.fromhex(cfg[key])
    pol=_json(_mount_file("ga4-consent-oidc-policy.json",131072,return_data=True))
    if type(pol) is not dict or set(pol)!={"issuer","authorization_endpoint","token_endpoint","jwks_endpoint","client_id","provider_ref","keys","bindings","mfa_acr"}:raise ValueError("consent policy")
    policy=ProviderPolicy(**{k:v for k,v in pol.items() if k not in ("keys","bindings","mfa_acr")},
        keys={k:load_pem_public_key(v.encode("ascii")) for k,v in pol["keys"].items()},bindings={k:SubjectBinding(**v) for k,v in pol["bindings"].items()},mfa_acr=frozenset(pol["mfa_acr"]))
    pin=_policy_pin(policy,cfg["tenant"],cfg["subject"])
    scope,peer,generation=digest("scopeSha256"),digest("peerSha256"),cfg["reviewGeneration"]
    action=action_digest(scope,generation,peer,pin,cfg["tenant"],cfg["subject"])
    params=_fixed_dsn(database,conninfo_to_dict)
    db=GA4ConsentDB(lambda:psycopg.connect(**params,autocommit=False,application_name="smarton-ga4-consent"),database=database,peer=peer,action=action)
    secret=_mount_file("ga4-consent-oidc-client-secret",1024,return_data=True)
    return GA4ConsentOperator(policy,PinnedTokenExchange(policy,client_secret=secret),db,scope=scope,generation=generation,tenant=cfg["tenant"],subject=cfg["subject"])

def main():
    try:
        result=load_operator()
        print("DISABLED" if result is None else "CONSENT_UI_AND_EXECUTION_HOLD")
        return 0 if result is None else 2
    except Exception:
        print("HOLD")
        return 2

if __name__=="__main__":raise SystemExit(main())
