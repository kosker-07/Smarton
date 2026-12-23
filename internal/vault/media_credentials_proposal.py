"""Separate CR18 fixture-only credential envelope and exact wire binding.

No provider authorization format, network, HTTP route, live credential loader,
DB migration or canonical enable. AES-GCM structure follows reviewed separate
key/AAD patterns, never reuses the GPT vault or credential/cap.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,re,secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from internal.skills.higgsfield_transport import DispatchPermit,Record,MediaScope,_scope_ok,_record_ok,_id,_uuid,MODEL_IMAGE,MODEL_VIDEO

HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
REF=re.compile(r'media-ref-[a-f0-9]{32}',re.ASCII)
VERSION=re.compile(r'[A-Za-z0-9_-]{1,64}',re.ASCII)
MAX_GEN=9007199254740991
FIXTURE_PREFIX=b'CR18-FIXTURE-ONLY:'
def _hash(value):return type(value) is str and HEX.fullmatch(value) is not None
def _encode(values):
    # PostgreSQL jsonb_build_array(... )::text for this ASCII string/int/null
    # array only. Never use this on arbitrary JSON or provider payload.
    return json.dumps(values,ensure_ascii=True,allow_nan=False,separators=(', ',': ')).encode('ascii')

@dataclass(frozen=True,slots=True,repr=False)
class AccountBinding:
    tenant:str
    account_ref:str
    account_sha256:str
    account_evidence_sha256:str
    configuration_sha256:str

def valid_account(a):return type(a) is AccountBinding and _id(a.tenant) and _id(a.account_ref) and all(map(_hash,(a.account_sha256,a.account_evidence_sha256,a.configuration_sha256)))

@dataclass(frozen=True,slots=True,repr=False)
class Envelope:
    account:AccountBinding
    generation:int
    ref:str
    version:str
    nonce:bytes
    ciphertext:bytes

def valid_envelope(e):
    return type(e) is Envelope and valid_account(e.account) and type(e.generation) is int and 1<=e.generation<=MAX_GEN and type(e.ref) is str and REF.fullmatch(e.ref) is not None and type(e.version) is str and VERSION.fullmatch(e.version) is not None and type(e.nonce) is bytes and len(e.nonce)==12 and type(e.ciphertext) is bytes and 17<=len(e.ciphertext)<=4112

def _aad(account,ref,generation,version):return _encode(['smarton-media-vault-v1',account.tenant,account.account_ref,account.account_sha256,account.account_evidence_sha256,account.configuration_sha256,ref,generation,version])
def envelope_sha256(e):
    if not valid_envelope(e):raise ValueError('media_envelope')
    return sha256(_encode([e.ref,e.version,e.nonce.hex(),e.ciphertext.hex()])).hexdigest()

class FixtureMediaCipher:
    """The only implemented credential payload is explicitly synthetic.

    A future actual provider credential codec must be independently reviewed;
    opaque real secrets are intentionally refused even with fixture=True.
    """
    def __init__(self,*,key_loader,version,fixture_enabled=False):
        if not callable(key_loader) or type(version) is not str or not VERSION.fullmatch(version) or type(fixture_enabled) is not bool:raise ValueError('media_configuration')
        self._loader=key_loader;self._version=version;self._fixture=fixture_enabled
    def _aes(self,version):
        k=self._loader(version)
        if type(k) is not bytes or len(k)!=32:raise ValueError('media_key')
        return AESGCM(k)
    def _payload(self,p):
        # Strict synthetic marker and ASCII fixture token; never actual auth.
        return self._fixture and type(p) is bytes and 19<=len(p)<=128 and p.startswith(FIXTURE_PREFIX) and re.fullmatch(rb'[A-Za-z0-9_-]+',p[len(FIXTURE_PREFIX):]) is not None
    def seal(self,account,generation,payload):
        if not valid_account(account) or type(generation) is not int or not 1<=generation<=MAX_GEN or not self._payload(payload):raise ValueError('media_fixture_denied')
        ref='media-ref-'+secrets.token_hex(16);nonce=secrets.token_bytes(12);version=self._version
        ciphertext=self._aes(version).encrypt(nonce,payload,_aad(account,ref,generation,version))
        return Envelope(account,generation,ref,version,nonce,ciphertext)
    def open_storage_fixture(self,expected,e):
        """AES storage primitive only; never a provider authorization or release."""
        if not self._fixture or not valid_account(expected) or not valid_envelope(e) or e.account!=expected:raise ValueError('media_fixture_denied')
        try:raw=self._aes(e.version).decrypt(e.nonce,e.ciphertext,_aad(expected,e.ref,e.generation,e.version))
        except Exception:raise ValueError('media_envelope') from None
        if not self._payload(raw):raise ValueError('media_fixture_denied')
        return raw
    def release_fixture_after_presend(self,expected,b,row,*,now_ms):
        """Decode synthetic payload only after matching committed SQL metadata.

        This is a fixture assertion, not a capability for arbitrary callers:
        only a future independently reviewed DB/worker can authenticate origin
        of row. No real secret codec or production transport exists here.
        """
        if not valid_account(expected) or not match_presend(b,row,now_ms=now_ms) or b.envelope.account!=expected:
            raise ValueError('media_fixture_presend_denied')
        return self.open_storage_fixture(expected,b.envelope)

@dataclass(frozen=True,slots=True,repr=False)
class WireClaim:
    permit:DispatchPermit
    worker_actor:str
    lease_generation:int
    claim_token:str

def _claim_sha256(c):
    if type(c) is not WireClaim or not _uuid(c.claim_token):raise ValueError('media_claim')
    return sha256(c.claim_token.encode('ascii')).hexdigest()

def wire_sha256(c):
    if type(c) is not WireClaim or not _id(c.worker_actor) or type(c.lease_generation) is not int or c.lease_generation not in (1,2) or type(c.permit) is not DispatchPermit or not _uuid(c.claim_token):raise ValueError('media_claim')
    p=c.permit;r=p.record
    if type(r) is not Record or type(r.scope) is not MediaScope:raise ValueError('media_claim')
    s=r.scope
    if type(s.role) is not str or not _scope_ok(s) or not _record_ok(r,s) or type(p.expiry_ms) is not int or type(p.replay_until_ms) is not int or type(p.retention_seconds) is not int or not 3600<=p.retention_seconds<=604800:raise ValueError('media_claim')
    op=p.operation
    if type(op) is not str:raise ValueError('media_claim')
    if op=='submit' and r.request_id is None:
        method='POST';path='/'+(MODEL_IMAGE if s.role=='A04' else MODEL_VIDEO)
    elif op=='poll' and r.request_id is not None:method='GET';path=f'/requests/{r.request_id}/status'
    elif op=='cancel' and r.request_id is not None and r.state=='queued':method='POST';path=f'/requests/{r.request_id}/cancel'
    else:raise ValueError('media_claim')
    return sha256(_encode(['smarton-media-wire-v1',s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,c.worker_actor,c.lease_generation,r.revision,r.idempotency_key,c.claim_token,op,r.fingerprint,r.request_id,method,path,p.retention_seconds])).hexdigest()

@dataclass(frozen=True,slots=True,repr=False)
class ResolvedBinding:
    claim:WireClaim
    envelope:Envelope
    wire_sha256:str
    grant_sha256:str
    effective_until_ms:int

_META=frozenset({'wire','claim','grant','account','evidence','config','ref','generation','version','until'})
def _valid_meta(row):
    return type(row) is dict and set(row)==_META and all(_hash(row[k]) for k in ('wire','claim','grant','account','evidence','config')) and type(row['ref']) is str and REF.fullmatch(row['ref']) is not None and type(row['version']) is str and VERSION.fullmatch(row['version']) is not None and type(row['generation']) is int and 1<=row['generation']<=MAX_GEN and type(row['until']) is int and row['until']>0

def _expected_meta(b):
    e=b.envelope;a=e.account
    return {'wire':b.wire_sha256,'claim':_claim_sha256(b.claim),'grant':b.grant_sha256,'account':a.account_sha256,'evidence':a.account_evidence_sha256,'config':a.configuration_sha256,'ref':e.ref,'generation':e.generation,'version':e.version,'until':b.effective_until_ms}

def _effective(b,now_ms):
    p=b.claim.permit
    limit=min(p.expiry_ms,p.replay_until_ms) if p.operation=='submit' else p.expiry_ms
    return type(now_ms) is int and type(b.effective_until_ms) is int and now_ms<b.effective_until_ms<=limit

def parse_resolution(claim,expected_account,row,*,now_ms):
    """Validate exact DB returned ciphertext + binding, never a browser DTO."""
    digest=wire_sha256(claim);scope=claim.permit.record.scope
    if not valid_account(expected_account) or (expected_account.tenant,expected_account.account_ref)!=(scope.tenant,scope.account_ref) or type(row) is not dict or set(row)!=_META|{'nonce','ciphertext'} or not _valid_meta({k:row[k] for k in _META}):raise ValueError('media_resolution')
    if type(row['nonce']) is not str or not re.fullmatch(r'[a-f0-9]{24}',row['nonce']) or type(row['ciphertext']) is not str or not 34<=len(row['ciphertext'])<=8224 or len(row['ciphertext'])%2 or not re.fullmatch(r'[a-f0-9]+',row['ciphertext']):raise ValueError('media_resolution')
    e=Envelope(expected_account,row['generation'],row['ref'],row['version'],bytes.fromhex(row['nonce']),bytes.fromhex(row['ciphertext']))
    b=ResolvedBinding(claim,e,digest,row['grant'],row['until'])
    if not valid_envelope(e) or {k:row[k] for k in _META}!=_expected_meta(b) or not _effective(b,now_ms):raise ValueError('media_resolution')
    return b

def match_presend(b,row,*,now_ms):
    """Exact postcommit metadata compare; authorization still originates in SQL."""
    if type(b) is not ResolvedBinding or not valid_envelope(b.envelope) or not _hash(b.grant_sha256) or not _hash(b.wire_sha256) or not _valid_meta(row):return False
    try:
        if wire_sha256(b.claim)!=b.wire_sha256 or not _effective(b,now_ms):return False
        scope=b.claim.permit.record.scope;account=b.envelope.account
        if (account.tenant,account.account_ref)!=(scope.tenant,scope.account_ref):return False
        return row==_expected_meta(b)
    except (ValueError,TypeError,AttributeError):return False
