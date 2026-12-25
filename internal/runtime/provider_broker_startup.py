"""Fixed, default-off broker metadata startup for managed DeepSeek stages.

This is an actual executable startup check for the independent broker principal,
not an execution authorization. The broker cannot open a provider credential,
consume a canonical attempt or dispatch. A successful metadata attestation
still exits HOLD; no launch is burned by probing startup.
"""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
import fcntl
import os
from pathlib import Path
import socket
import stat
import sys
import time

from internal.runtime.provider_broker_process_proposal import (
    ProviderPeerBinding, _binding_valid, _load_binding, _parse, _peer, _wire,
)
from internal.runtime.role_process_preflight import (
    CA, DB_RE, parse_dsn, verify_connection,
)
from internal.skills.loader import _hex

ROLE = 'customer_strategy_transport_broker'
DSN = 'smarton-customer-strategy-transport-broker-dsn'
ROOT = Path('/run/secrets')
ATTEST = 'snapshot_v1.attest_broker_launch(text,text,text,bigint,text,text,text,text,timestamptz)'
_EXPECTED_FUNCTIONS = (
    ATTEST,
    'snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz)',
    'snapshot_v1.broker_mark_unknown(bigint,text)',
)
# Exact reviewed application SQL bodies: a similarly named function, a
# permissive replacement ACL or an acquired worker consume grant is not proof.
_PINS = (
    (ATTEST,'edd19a618c2bbc57341d092babb7fe3c0b522f108368d4f9d96127e435346ff2',True,'v',True),
    (_EXPECTED_FUNCTIONS[1],'a4483cfe88111d9eba57442b9d58a9ad8c9b6d3c9dbe150cd38ee7591f368dd7',True,'v',True),
    (_EXPECTED_FUNCTIONS[2],'9376fb1dc29ffcb97bdd433a04306126e373462e7edf6c2b3fff8d0a0f7c3566',True,'v',True),
    ('snapshot_v1.broker_metadata_acl()','8dbb537ebda6cce91132809f230b191096cc08aea48b8386079d077554281d05',False,'s',False),
    ('snapshot_v1.broker_metadata_prerequisites()','bc46cd7367d0c3bb1c0bd635b782d4e79d10819611d13be55f1fa5137fe1e90f',False,'s',False),
    ('snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','f4a0b5ed6f6f7a5e543356fa89ae412055bfe05f2938a4a2148308ffd992190a',True,'v',False),
)
_PIN_SQL = """SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,
    p.provolatile::text,r.rolname,cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
    has_function_privilege(session_user,p.oid,'EXECUTE'),
    NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
      WHERE a.grantee<>p.proowner AND NOT (%s AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=session_user)
         AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
    FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure(%s)"""
# Descriptor numbers are fixed by a trusted local supervisor, not CLI/env input.
_BINDING_FD, _PEER_FD, _PLAN_FD = 3, 4, 5


class BrokerStartupBlocked(RuntimeError):
    """Fixed failure code; no exception text from credentials, SQL or peers."""


def _need(ok):
    if not ok:
        raise BrokerStartupBlocked('broker_metadata_startup_unavailable')


def _root_descriptor(fd):
    _need(type(fd) is int and fd >= 0)
    _need(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
    a = os.fstat(fd)
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_nlink,
                s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    _need(stat.S_ISREG(a.st_mode) and a.st_uid == 0 and a.st_nlink == 1
          and stat.S_IMODE(a.st_mode) in (0o400, 0o440, 0o444) and 0 < a.st_size <= 4096)
    raw = os.pread(fd, 4097, 0)
    _need(len(raw) == a.st_size and identity(os.fstat(fd)) == identity(a))
    return raw


def parse_plan(raw, binding):
    """Root-owned plan is inseparable from the exact independently bound IPC."""
    data = _parse(raw, 4096)
    _need(type(binding) is ProviderPeerBinding
          and set(data) == {'purpose', 'database', 'binding_sha256', 'plan_sha256'}
          and data['purpose'] == 'managed-broker-metadata-startup-v1'
          and type(data['database']) is str and DB_RE.fullmatch(data['database'])
          and _hex(data['plan_sha256'])
          and data['binding_sha256'] == sha256(_wire(asdict(binding))).hexdigest())
    return data['database'], data['plan_sha256']


def _load_database(database):
    # Only the dedicated metadata principal and public database CA are mounted;
    # no role-attempt runtime password, worker or vault/decrypt material.
    d = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ds = os.fstat(d)
        _need(ds.st_uid == 0 and not ds.st_mode & 0o022
              and set(os.listdir(d)) == {CA, DSN})
        def read(name, limit):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
            try:
                a = os.fstat(fd)
                _need(stat.S_ISREG(a.st_mode) and a.st_uid == 0 and a.st_nlink == 1
                      and stat.S_IMODE(a.st_mode) in ((0o400, 0o440, 0o444) if name == CA else (0o400, 0o440))
                      and 0 < a.st_size <= limit)
                raw = os.pread(fd, limit + 1, 0)
                b = os.fstat(fd)
                _need(len(raw) == a.st_size and
                      (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns) ==
                      (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
                return raw
            finally:
                os.close(fd)
        read(CA, 65536)
        cfg = parse_dsn(read(DSN, 4096), ROLE, database)
        return cfg
    finally:
        os.close(d)


class BrokerMetadataRepository:
    """Concrete dedicated TLS-only SQL gateway. It exposes a boolean, never
    approval bytes, a credential, dispatch permit, or a consuming callback.

    The database RPC checks the exact immutable launch approval digest and
    independent broker scope/epoch, approved request and payload, expiry,
    existing presend observation, recovery, replay and revocation metadata.
    This is not actual current canonical stage/hold/key verification.
    """
    def __init__(self, connections, database, binding, plan_sha, peer_current, *, clock=time.time):
        _need(callable(connections) and type(database) is str and DB_RE.fullmatch(database)
              and _binding_valid(binding, clock) and _hex(plan_sha) and callable(peer_current))
        self._connection = connections
        self._database = database
        self._binding = binding
        self._plan_sha = plan_sha
        self._current = peer_current
        self._clock = clock
        self._used = False

    def attest_once(self):
        # Do not retry a stale or unconfirmed transaction, even though this
        # particular endpoint has no mutation. Do not retain the connection.
        if self._used:
            return False
        self._used = True
        b = self._binding
        try:
            if not self._current() or not _binding_valid(b, self._clock):
                return False
            with closing(self._connection()) as db:
                verify_connection(db, ROLE, self._database, {ROLE: {
                    'tablePrivilegeException': False, 'functions': _EXPECTED_FUNCTIONS,
                    'zeroParameterLogging': True,
                }})
                # verify_connection independently proves authenticated TLS and
                # exact narrow database role/ACL. The definer checks all other
                # sensitive schemas and locks actual bound metadata itself.
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='2s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    for sig,digest,definer,volatility,grant in _PINS:
                        if db.execute(_PIN_SQL,(grant,sig)).fetchone() != (digest,definer,volatility,'snapshot_owner',True,grant,True):
                            return False
                    if not self._current() or not _binding_valid(b, self._clock):
                        return False
                    row = db.execute("SELECT snapshot_v1.attest_broker_launch(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",
                        (b.tenant,b.subject,b.job_id,b.launch_epoch,b.launch_sha256,self._plan_sha,
                         b.request_sha256,b.payload_sha256,b.expires_at)).fetchone()
                return row == (True,) and self._current() and _binding_valid(b, self._clock)
        except Exception:
            return False


def startup(binding_fd, peer, plan_fd):
    """Actual read-only metadata startup, called only by the fixed entry point."""
    _need(os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE') == 'authorized_metadata_preflight')
    _need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_')) or
                  k.lower().endswith('_proxy') or k in (
                      'PYTHONPATH','PYTHONHOME','PYTHONUSERBASE','PYTHONPLATLIBDIR','PYTHONPYCACHEPREFIX',
                      'PYTHONSTARTUP','SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY',
                  ) for k in os.environ))
    b = _load_binding(binding_fd, time.time)
    _need(b is not None)
    current = lambda: _peer(peer,b,'broker',time.time)
    _need(current())
    database, plan_sha = parse_plan(_root_descriptor(plan_fd), b)
    config = _load_database(database)
    _need(current())
    import psycopg
    gateway = BrokerMetadataRepository(lambda: psycopg.connect(**config,autocommit=False),
                                        database,b,plan_sha,current)
    return gateway.attest_once()


def main():
    # Even a successful attestation never starts ProviderBrokerServer or a
    # credential resolver; canonical broker-exclusive consume/presend is absent.
    try:
        _need(len(sys.argv) == 1)
        with socket.socket(fileno=_PEER_FD) as peer:
            passed = startup(_BINDING_FD,peer,_PLAN_FD)
        if passed:
            print('provider broker: HOLD (metadata verified; canonical transport unavailable)',flush=True)
            return 78
    except Exception:
        pass
    print('provider broker: HOLD (metadata startup unavailable)',flush=True)
    return 78


if __name__ == '__main__':
    sys.exit(main())
