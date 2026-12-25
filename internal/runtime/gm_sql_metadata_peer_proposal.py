"""Review-only concrete SQL transaction callback for GM metadata peer.

No raw source/storage access, provider route or provisioner. Each separately
authenticated process gets only its own fixed DB connection factory. Static
scope/witness/request hashes below are metadata context identifiers, NOT
bearer authority, source transaction IDs, or provider request payload hashes.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re
import time
from internal.runtime.gm_metadata_peer_proposal import PeerBinding, MetadataWitness

_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_DB=re.compile(r"[A-Za-z0-9_-]{1,63}\Z",re.ASCII)
_SOURCE="gm_plan_projector"
_CUSTODY="customer_strategy_gm_custody_reader"
_PUBLISH="SELECT * FROM gm_full_witness_v1.publish()"
_SOURCE_CURRENT="SELECT * FROM gm_full_witness_v1.source_current()"
_BEGIN="SELECT * FROM gm_full_witness_v1.observe_begin()"
_CUSTODY_CURRENT="SELECT * FROM gm_full_witness_v1.observe_current()"
_FINISH="SELECT * FROM gm_full_witness_v1.observe_finish()"
_FORM2="SELECT * FROM gm_form2_v1.current()"


class MetadataLockDenied(RuntimeError):
    """Fixed denial, never include connection strings or source data."""


@dataclass(frozen=True,repr=False)
class ScopeMetadata:
    enrollment_sha256:str
    custody_sha256:str
    private_sources_sha256:str
    seal_sha256:str
    source_tuple_sha256:str
    brand_sha256:str
    goals_caps_sha256:str
    enrollment_expires_at:int
    require_form2:bool = True


def _sha(v):return type(v) is str and _SHA.fullmatch(v) is not None
def _clock(v):return type(v) in (int,float) and math.isfinite(v) and v>0
def _digest(items):
    return sha256(json.dumps(items,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()

def _scope_valid(s):
    return (type(s) is ScopeMetadata and all(_sha(x) for x in (
        s.enrollment_sha256,s.custody_sha256,s.private_sources_sha256,
        s.seal_sha256,s.source_tuple_sha256,s.brand_sha256,s.goals_caps_sha256))
        and type(s.enrollment_expires_at) is int and s.enrollment_expires_at>0
        and type(s.require_form2) is bool)

def static_peer_fields(scope,peer_expiry):
    """Offline exact metadata only. Neither hash proves current authority."""
    if not _scope_valid(scope) or type(peer_expiry) is not int or not 0<peer_expiry<=scope.enrollment_expires_at:
        raise MetadataLockDenied("invalid exact metadata scope")
    scope_sha=_digest(["smarton-gm-peer-static-scope-v1",
        scope.enrollment_sha256,scope.custody_sha256,scope.private_sources_sha256,
        scope.seal_sha256,scope.source_tuple_sha256,scope.brand_sha256,
        scope.goals_caps_sha256,scope.enrollment_expires_at,scope.require_form2])
    # Peer protocol names this witness_sha; deliberately static metadata only.
    witness_sha=_digest(["smarton-gm-peer-static-binding-v1",scope_sha,peer_expiry])
    request_sha=_digest(["smarton-gm-peer-metadata-request-v1",scope_sha,witness_sha,peer_expiry])
    return dict(enrollment_sha256=scope.enrollment_sha256,custody_sha256=scope.custody_sha256,
        scope_sha256=scope_sha,witness_sha256=witness_sha,request_sha256=request_sha,expires_at=peer_expiry)


class SQLMetadataPeerLock:
    """Fixed source OR custody role. No caller connection, path or SQL.

    Provide the factory only in the corresponding separately provisioned
    process; never mount both role credentials. PeerBinding is a static
    context check (MetadataPeer authenticates the actual OS peer); each
    current() independently verifies its actual SQL transaction witness.
    require_form2=True adds exact latest GA4 form2 prerequisite, NOT managed
    manifest authorization. Legacy canonical metadata mode is explicit False.
    """

    def __init__(self,*,side,scope,expected_database,connections=None,
                 enabled=False,clock=time.time,custody_wait_seconds=12):
        self._side=side
        self._scope=scope
        self._db=expected_database
        self._factory=connections
        self._clock=clock
        self._wait=custody_wait_seconds
        self._enabled=enabled is True

    def __call__(self,binding):
        return self._locked(binding)

    def _valid(self,binding):
        now=self._clock()
        return (self._enabled and self._side in ("source","custody")
            and _scope_valid(self._scope) and type(self._db) is str and _DB.fullmatch(self._db) is not None
            and callable(self._factory) and _clock(now) and type(self._wait) in (int,float)
            and 0<self._wait<=30 and type(binding) is PeerBinding
            and now<binding.expires_at<=min(now+120,self._scope.enrollment_expires_at)
            and all(getattr(binding,k)==v for k,v in static_peer_fields(self._scope,binding.expires_at).items()))

    def _identity(self,db,role):
        row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
            rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
            NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
            FROM pg_roles r WHERE rolname=current_user""").fetchone()
        if row!=(self._db,role,role,True,True,True):raise MetadataLockDenied("database identity denied")
        actual=db.execute("SELECT pg_backend_pid(),pg_current_xact_id_if_assigned()::text").fetchone()
        if type(actual) is not tuple or len(actual)!=2 or type(actual[0]) is not int or actual[0]<=0:
            raise MetadataLockDenied("database transaction identity denied")
        return actual

    def _source_match(self,rows):
        s=self._scope
        return (type(rows) is list and len(rows)==1 and type(rows[0]) is tuple and len(rows[0])==9
            and rows[0][:6]==(s.enrollment_sha256,s.seal_sha256,s.source_tuple_sha256,
                s.brand_sha256,s.goals_caps_sha256,s.enrollment_expires_at)
            and rows[0][6] is True and rows[0][7] is False and rows[0][8] is False)

    def _custody_match(self,rows):
        s=self._scope
        return (type(rows) is list and len(rows)==1 and type(rows[0]) is tuple and len(rows[0])==7
            and rows[0][:4]==(s.enrollment_sha256,s.custody_sha256,s.private_sources_sha256,s.enrollment_expires_at)
            and rows[0][4] is True and rows[0][5] is False and rows[0][6] is False)

    def _form2(self,db):
        if not self._scope.require_form2:return True
        rows=db.execute(_FORM2).fetchall()
        return (type(rows) is list and len(rows)==1 and type(rows[0]) is tuple and len(rows[0])==5
            and rows[0][:2]==(self._scope.enrollment_sha256,self._scope.enrollment_expires_at)
            and rows[0][2] is True and rows[0][3] is False and rows[0][4] is False)

    @contextmanager
    def _locked(self,binding):
        active=False
        try:
            if not self._valid(binding):raise MetadataLockDenied("binding denied")
            role=_SOURCE if self._side=="source" else _CUSTODY
            with closing(self._factory()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise MetadataLockDenied("transaction not idle")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='30s'")
                    self._identity(db,role)
                    if self._side=="source":
                        if not self._source_match(db.execute(_PUBLISH).fetchall()) or not self._form2(db):
                            raise MetadataLockDenied("full source proof denied")
                    else:
                        # Only bounded wait for separately authenticated source
                        # to publish its already-checked full-proof row. No
                        # external retries, no caller identity, same DB tx.
                        deadline=time.monotonic()+min(self._wait,binding.expires_at-self._clock())
                        while True:
                            rows=db.execute(_BEGIN).fetchall()
                            if self._custody_match(rows):break
                            if rows or time.monotonic()>=deadline or not self._valid(binding):
                                raise MetadataLockDenied("full custody witness denied")
                            time.sleep(.05)
                    ident=self._identity(db,role)
                    if type(ident[1]) is not str or not ident[1]:raise MetadataLockDenied("transaction not pinned")
                    active=True
                    def current():
                        try:
                            if not active or not self._valid(binding) or self._identity(db,role)!=ident:return None
                            if self._side=="source":
                                if not self._source_match(db.execute(_SOURCE_CURRENT).fetchall()) or not self._form2(db):return None
                            elif not self._custody_match(db.execute(_CUSTODY_CURRENT).fetchall()):return None
                            if self._identity(db,role)!=ident or not self._valid(binding):return None
                            return MetadataWitness(binding.enrollment_sha256,binding.custody_sha256,
                                binding.scope_sha256,binding.witness_sha256,binding.expires_at,False,False)
                        except Exception:return None
                    try:
                        yield current
                        if current() is None:raise MetadataLockDenied("final current witness denied")
                        if self._side=="custody":
                            if not self._custody_match(db.execute(_FINISH).fetchall()) or self._identity(db,role)!=ident:
                                raise MetadataLockDenied("custody finish denied")
                    finally:active=False
        except Exception:
            active=False
            raise MetadataLockDenied("metadata authority unavailable") from None
