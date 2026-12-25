"""Concrete default-off GM post-form2 metadata peer transaction adapter.

For the existing root-bound MetadataPeer (actual kernel UID/PID/start-tick).
The independently provisioned source and raw-custody processes receive only
their own fixed DB factory. No profile/store bytes, provider, caller-selected
database, or storage permission. A returned MetadataWitness ALWAYS has both
authorization flags false. The committed registration binds the independently
observed source XID and cannot be replayed with a new source transaction.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re
import time

from internal.runtime.gm_metadata_peer_proposal import PeerBinding, MetadataWitness
from internal.runtime.gm_sql_metadata_peer_proposal import MetadataLockDenied

_SHA = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_DB = re.compile(r"[A-Za-z0-9_-]{1,63}\Z", re.ASCII)
_SOURCE = "gm_plan_projector"
_CUSTODY = "gm_raw_storage_witness"

@dataclass(frozen=True, repr=False)
class RawScopeMetadata:
    enrollment_sha256: str
    custody_sha256: str
    raw_scope_sha256: str
    source_uid: int
    custody_uid: int
    enrollment_expires_at: int

def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None

def _valid(scope):
    return (type(scope) is RawScopeMetadata
            and all(_sha(x) for x in (scope.enrollment_sha256, scope.custody_sha256, scope.raw_scope_sha256))
            and all(type(x) is int and x > 0 for x in (scope.source_uid, scope.custody_uid, scope.enrollment_expires_at))
            and scope.source_uid != scope.custody_uid)

def _digest(items):
    return sha256(json.dumps(items, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()

def raw_peer_fields(scope, peer_expiry):
    if not _valid(scope) or type(peer_expiry) is not int or not 0 < peer_expiry <= scope.enrollment_expires_at:
        raise MetadataLockDenied("raw metadata binding denied")
    scope_sha = _digest(["smarton-gm-raw-live-peer-v1", scope.enrollment_sha256,
                         scope.custody_sha256, scope.raw_scope_sha256, scope.source_uid,
                         scope.custody_uid, scope.enrollment_expires_at])
    witness = _digest(["smarton-gm-raw-live-metadata-v1", scope_sha, peer_expiry])
    return dict(enrollment_sha256=scope.enrollment_sha256, custody_sha256=scope.custody_sha256,
                scope_sha256=scope_sha, witness_sha256=witness,
                request_sha256=_digest(["smarton-gm-raw-live-request-v1", scope_sha, witness, peer_expiry]),
                expires_at=peer_expiry)

class SQLRawPurposePeerLock:
    """Fixed SQL side; pass only as the lock callback to MetadataPeer.

    The source holds the actual source/credential/managed locks throughout.
    The raw custody role first commits an exact one-time source registration,
    then opens its own separate transaction and locks that committed witness.
    Failure after registration never causes re-registration or a new binding.
    """
    def __init__(self, *, side, scope, expected_database, connections=None,
                 enabled=False, clock=time.time, custody_wait_seconds=20):
        self._side, self._scope, self._db = side, scope, expected_database
        self._factory, self._enabled, self._clock = connections, enabled is True, clock
        self._wait = custody_wait_seconds

    def __call__(self, binding):
        return self._locked(binding)

    def _valid(self, binding):
        now = self._clock()
        return (self._enabled and self._side in ("source", "custody")
                and _valid(self._scope) and callable(self._factory)
                and type(self._db) is str and _DB.fullmatch(self._db) is not None
                and type(now) in (int, float) and math.isfinite(now) and now > 0
                and type(self._wait) in (int, float) and 0 < self._wait <= 30
                and type(binding) is PeerBinding
                and (binding.source_uid, binding.custody_uid) == (self._scope.source_uid, self._scope.custody_uid)
                and now < binding.expires_at <= min(now + 120, self._scope.enrollment_expires_at)
                and all(getattr(binding, k) == v for k, v in raw_peer_fields(self._scope, binding.expires_at).items()))

    def _identity(self, db, role):
        row = db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
            rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
            NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
            coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false)
            FROM pg_roles r WHERE rolname=current_user""").fetchone()
        if row != (self._db, role, role, True, True, True,True):
            raise MetadataLockDenied("raw witness database identity denied")
        return db.execute("SELECT pg_backend_pid(),pg_current_xact_id_if_assigned()::text").fetchone()

    def _prepare(self, db, role):
        # Read only libpq's actual sslmode option. ConnectionInfo.get_parameters()
        # computes Path.home() for defaults, which fails for a deliberately
        # passwd/home-less isolated UID. No home/default service discovery.
        sslmode=[option.val for option in db.pgconn.info if option.keyword==b"sslmode"]
        if db.autocommit is not False or sslmode!=[b"verify-full"]:
            raise MetadataLockDenied("raw witness requires verified private TLS transaction")
        db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        db.execute("SET LOCAL lock_timeout='3s'")
        db.execute("SET LOCAL statement_timeout='30s'")
        self._identity(db, role)

    def _sql(self, db, operation):
        # Fixed allowlist, never a caller-supplied SQL fragment.
        statements = {
            "publish": "SELECT gm_raw_live_v1.publish(%s)",
            "source_current": "SELECT gm_raw_live_v1.source_current(%s)",
            "custody_ready": "SELECT gm_raw_live_v1.custody_ready(%s)",
            "register": "SELECT gm_raw_live_v1.register(%s)",
            "custody_begin": "SELECT gm_raw_live_v1.custody_begin(%s)",
            "custody_current": "SELECT gm_raw_live_v1.custody_current(%s)",
            "custody_finish": "SELECT gm_raw_live_v1.custody_finish(%s)",
        }
        row = db.execute(statements[operation], (self._scope.raw_scope_sha256,)).fetchone()
        return type(row) is tuple and len(row) == 1 and row[0] is True

    def _binding(self, db):
        row = db.execute("SELECT gm_raw_live_v1.binding_matches(%s,%s,%s,%s,%s,%s)",
                         (self._scope.raw_scope_sha256, self._scope.enrollment_sha256, self._scope.custody_sha256,
                          self._scope.source_uid, self._scope.custody_uid, self._scope.enrollment_expires_at)).fetchone()
        return type(row) is tuple and len(row) == 1 and row[0] is True

    def _register(self, binding, role):
        deadline = time.monotonic() + min(self._wait, binding.expires_at - self._clock())
        # Readiness polls use separate short transactions: never hold a
        # source/custody shared lock while waiting for the source to publish.
        while self._valid(binding) and time.monotonic() < deadline:
            with closing(self._factory()) as db:
                if db.info.transaction_status.name != "IDLE":
                    raise MetadataLockDenied("raw witness transaction not idle")
                with db.transaction():
                    self._prepare(db, role)
                    if not self._binding(db):
                        raise MetadataLockDenied("raw witness approval binding denied")
                    if self._sql(db, "custody_ready"):
                        if not self._sql(db, "register"):
                            raise MetadataLockDenied("raw witness registration refused")
                        # Commit occurs on context exit before returning to
                        # the next independent custody transaction.
                        return
            time.sleep(.05)
        raise MetadataLockDenied("raw witness source not available")

    @contextmanager
    def _locked(self, binding):
        active = False
        phase = "binding"
        try:
            if not self._valid(binding):
                raise MetadataLockDenied("raw witness binding denied")
            role = _SOURCE if self._side == "source" else _CUSTODY
            if role == _CUSTODY:
                phase = "registration"
                self._register(binding, role)
            phase = "connect"
            with closing(self._factory()) as db:
                if db.info.transaction_status.name != "IDLE":
                    raise MetadataLockDenied("raw witness transaction not idle")
                with db.transaction():
                    phase = "prepare"
                    self._prepare(db, role)
                    phase = "entry"
                    operation = "publish" if role == _SOURCE else "custody_begin"
                    if not self._binding(db) or not self._sql(db, operation):
                        raise MetadataLockDenied("raw witness entry denied")
                    phase = "pin"
                    identity = self._identity(db, role)
                    if (type(identity) is not tuple or len(identity) != 2 or type(identity[0]) is not int
                            or identity[0] <= 0 or type(identity[1]) is not str or not identity[1]):
                        raise MetadataLockDenied("raw witness transaction unpinned")
                    active = True
                    def current():
                        try:
                            if not active or not self._valid(binding) or self._identity(db, role) != identity:
                                return None
                            name = "source_current" if role == _SOURCE else "custody_current"
                            if not self._binding(db) or not self._sql(db, name) or self._identity(db, role) != identity or not self._valid(binding):
                                return None
                            return MetadataWitness(binding.enrollment_sha256, binding.custody_sha256,
                                                   binding.scope_sha256, binding.witness_sha256,
                                                   binding.expires_at, False, False)
                        except Exception:
                            return None
                    try:
                        phase = "current"
                        yield current
                        if current() is None:
                            raise MetadataLockDenied("raw witness final current denied")
                        if role == _CUSTODY and not self._sql(db, "custody_finish"):
                            raise MetadataLockDenied("raw witness finish denied")
                    finally:
                        active = False
        except MetadataLockDenied:
            active = False
            raise
        except Exception as exc:
            active = False
            # Fixed phase, exception class and five-character sqlstate only:
            # no SQL text, connection info, credentials or raw data.
            state=getattr(exc,"sqlstate",None)
            safe_state=state if type(state) is str and re.fullmatch(r"[A-Z0-9]{5}",state) else "none"
            name=type(exc).__name__
            safe_name=name if re.fullmatch(r"[A-Za-z0-9_]{1,64}",name) else "error"
            raise MetadataLockDenied("raw witness unavailable:"+phase+":"+safe_name+":"+safe_state) from None
