"""W08 draft jobs. All references are immutable versions, never raw payloads.

The trusted service supplies verified tenant/worker identities and a factory
for fresh psycopg 3 connections (queue_service, default tuple rows). No caller
SQL, model access, review authority or dispatch. Each method owns its commit.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import re


def _ref(value):
    if type(value) is not str or not re.fullmatch(r'[\w][\w.:-]{0,127}', value):
        raise ValueError('invalid queue reference')
    return value


@dataclass(frozen=True)
class Lease:
    tenant: str
    name: str
    worker: str
    generation: int
    input_ref: str


class DraftAdmission:
    """Bind Service(submit=adapter.submit, queue_ready=adapter.ready, ...).

    Inject D02 Context and Submission classes at composition. The trusted
    policy must implement resolve(cur, tenant, subject): lock current draft
    permission and immutable input selection through commit, return that
    version reference or None. A snapshot read grant alone is insufficient.
    policy.ready(cur) probes the policy schema without writes or tenant data.
    """

    def __init__(self, connect, context_type, submission, policy):
        self._connect = connect
        self._context = context_type
        self._result = submission
        self._policy = policy

    def ready(self):
        try:
            with self._connect() as db, db.transaction(), db.cursor() as cur:
                cur.execute('SET TRANSACTION READ ONLY')
                cur.execute("SET LOCAL statement_timeout = '3s'")
                cur.execute('''SELECT current_user, nullif(current_setting('smarton.tenant',true),''),
                               row_security_active('queue_v1.job'),
                               row_security_active('queue_v1.outbox'),
                               row_security_active('queue_v1.acceptance'),
                               EXISTS (SELECT FROM pg_trigger WHERE tgrelid='queue_v1.job'::regclass
                                       AND tgname='transitions' AND tgenabled IN ('O','A'))''')
                if cur.fetchone() != ('queue_service', None, True, True, True, True):
                    return False
                cur.execute('''SELECT j.tenant,j.name,j.input_ref,j.parents,j.state,j.generation,
                               j.worker,j.expires,j.retry_at,j.deadline,j.draft,o.event_id,a.draft
                               FROM queue_v1.job j, queue_v1.outbox o, queue_v1.acceptance a
                               LIMIT 0''')
                return self._policy.ready(cur) is True
        except Exception:
            return False

    def submit(self, context, request_key):
        if (type(context) is not self._context or context.mfa is not True
                or context.can_submit is not True or type(context.subject) is not str
                or not context.subject.strip() or '\x00' in context.subject
                or type(request_key) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', request_key)):
            return self._result.DENIED
        queue = Queue(self._connect, context.tenant)
        # The input version is deliberately outside the key: a newer plan
        # cannot turn a retry into another job. Do not put subjects in events.
        fields = json.dumps([context.tenant, context.subject, request_key]).encode('ascii')
        name = 'strategy_draft:' + sha256(fields).hexdigest()
        with queue._transaction(admission=True) as cur:
            source = self._policy.resolve(cur, context.tenant, context.subject)
            if source is None:
                return self._result.DENIED
            # GM consumes this immutable evidence reference verbatim. A malformed
            # policy result is a service error, not an authorization denial.
            if type(source) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,95}', source):
                raise ValueError('invalid GM evidence reference')
            inserted = queue._insert(cur, name, source, {})
        # Propagate uncertain commit/close to Service (503); never retry here.
        return self._result.COMMITTED if inserted else self._result.DUPLICATE


class Queue:
    def __init__(self, connect, tenant):
        self._connect = connect
        self._tenant = _ref(tenant)

    @contextmanager
    def _transaction(self, *, admission=False):
        with self._connect() as db, db.transaction(), db.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            if admission:
                cur.execute("SET LOCAL statement_timeout = '3s'")
                cur.execute("SELECT current_user, row_security_active('queue_v1.job')")
                if cur.fetchone() != ('queue_service', True):
                    raise RuntimeError('invalid admission role')
            cur.execute("SELECT current_setting('smarton.tenant', true)")
            if cur.fetchone()[0]:
                raise RuntimeError('unexpected prior tenant')
            cur.execute("SELECT set_config('smarton.tenant', %s, true)", (self._tenant,))
            if cur.fetchone() != (self._tenant,):
                raise RuntimeError('tenant binding failed')
            yield cur

    def _insert(self, cur, name, input_ref, parents):
        cur.execute('''INSERT INTO queue_v1.job (tenant,name,input_ref,parents)
                       VALUES (%s,%s,%s,%s::jsonb) ON CONFLICT (tenant,name) DO NOTHING
                       RETURNING name''',
                    (self._tenant, name, input_ref, json.dumps(parents)))
        return cur.fetchone() is not None

    def submit(self, name, input_ref, parents=None):
        """Idempotency key = tenant + name. Submit in topological order."""
        _ref(name)
        if name.startswith('strategy_draft:'):
            raise ValueError('reserved admission key')
        _ref(input_ref)
        if parents is None:
            parents = {}
        if type(parents) is not dict or len(parents) > 64 or name in parents:
            raise ValueError('invalid dependencies')
        parents = {_ref(k): _ref(v) for k, v in parents.items()}
        with self._transaction() as cur:
            # Edges are immutable and only point to already committed jobs.
            # No forward edges, even when concurrent submissions race.
            if parents:
                cur.execute('''SELECT name FROM queue_v1.job
                               WHERE tenant=%s AND name=ANY(%s::text[])''',
                            (self._tenant, list(parents)))
                if len(cur.fetchall()) != len(parents):
                    raise ValueError('missing dependency')
            self._insert(cur, name, input_ref, parents)
            # Fresh snapshot after a concurrent insert commits.
            cur.execute('''SELECT state,input_ref,parents FROM queue_v1.job
                           WHERE tenant=%s AND name=%s''', (self._tenant, name))
            state, original, edges = cur.fetchone()
            if (original, edges) != (input_ref, parents):
                raise ValueError('conflicting replay')
            return state

    def claim(self, worker):
        _ref(worker)
        with self._transaction() as cur:
            # Bound cleanup separately: an expired backlog must not consume
            # the one claim slot or be mistaken for an empty queue.
            cur.execute('''WITH overdue AS (
                SELECT tenant,name FROM queue_v1.job
                WHERE tenant=%s AND state IN ('PLANNED','RETRY_WAIT')
                  AND deadline<=statement_timestamp()
                ORDER BY deadline,name LIMIT 100 FOR UPDATE SKIP LOCKED)
                UPDATE queue_v1.job j SET state='FAILED',retry_at=NULL
                FROM overdue d WHERE j.tenant=d.tenant AND j.name=d.name''', (self._tenant,))
            cur.execute('''SELECT name,input_ref FROM queue_v1.job j
                WHERE tenant=%s AND state IN ('PLANNED','RETRY_WAIT')
                  AND deadline>statement_timestamp()
                  AND (retry_at IS NULL OR retry_at <= statement_timestamp())
                  AND NOT EXISTS (
                    SELECT FROM jsonb_each_text(j.parents) p
                    WHERE NOT EXISTS (SELECT FROM queue_v1.acceptance a
                        WHERE a.tenant=j.tenant AND a.name=p.key AND a.draft=p.value))
                ORDER BY deadline,name LIMIT 1 FOR UPDATE SKIP LOCKED''', (self._tenant,))
            row = cur.fetchone()
            if not row:
                return None
            name, source = row
            key = self._tenant, name
            cur.execute('''UPDATE queue_v1.job SET state=CASE
                           WHEN deadline<=clock_timestamp() OR generation>=2 THEN 'FAILED'
                           ELSE 'READY' END, retry_at=NULL
                           WHERE tenant=%s AND name=%s RETURNING state''', key)
            if cur.fetchone()[0] != 'READY':
                return None
            cur.execute('''UPDATE queue_v1.job SET state='LEASED',worker=%s,
                           generation=generation+1,
                           expires=least(deadline,clock_timestamp()+interval '10 seconds')
                           WHERE tenant=%s AND name=%s RETURNING generation''', (worker, *key))
            generation, = cur.fetchone()
            cur.execute('''UPDATE queue_v1.job SET state='RUNNING'
                           WHERE tenant=%s AND name=%s AND expires>clock_timestamp()''', key)
            if cur.rowcount != 1:
                raise RuntimeError('lease expired during claim')
            return Lease(self._tenant, name, worker, generation, source)

    def _lock(self, cur, lease):
        if (type(lease) is not Lease or _ref(lease.tenant) != self._tenant
                or type(lease.generation) is not int or lease.generation not in (1, 2)):
            raise ValueError('invalid lease')
        key = self._tenant, _ref(lease.name)
        # Acquire before checking wall time: a lock wait may cross expiry.
        cur.execute('''SELECT 1 FROM queue_v1.job WHERE tenant=%s AND name=%s
                       AND worker=%s AND generation=%s AND input_ref=%s
                       AND state='RUNNING' FOR UPDATE''',
                    (*key, _ref(lease.worker), lease.generation, _ref(lease.input_ref)))
        return key if cur.fetchone() else None

    def finish(self, lease, draft):
        _ref(draft)
        with self._transaction() as cur:
            key = self._lock(cur, lease)
            if not key:
                return False
            cur.execute('''UPDATE queue_v1.job SET state='REVIEW_PENDING', draft=%s,
                           worker=NULL, expires=NULL WHERE tenant=%s AND name=%s
                           AND expires>clock_timestamp()''', (draft, *key))
            return cur.rowcount == 1

    def expired(self):
        """Read-only recovery inventory for the trusted reconciliation service."""
        with self._transaction() as cur:
            cur.execute('''SELECT tenant,name,worker,generation,input_ref FROM queue_v1.job
                           WHERE tenant=%s AND state='RUNNING' AND expires<=statement_timestamp()
                           ORDER BY expires,name LIMIT 100''', (self._tenant,))
            return [Lease(*row) for row in cur.fetchall()]

    def recover(self, lease, *, confirmed_unsent=False):
        """Only a trusted reconciliation result for this generation permits retry."""
        with self._transaction() as cur:
            key = self._lock(cur, lease)
            if not key:
                return None
            cur.execute('''WITH moment AS (SELECT clock_timestamp() AS t),
                decision AS (SELECT t, t+interval '2 seconds' AS next_try FROM moment)
                UPDATE queue_v1.job SET worker=NULL, expires=NULL,
                  state=CASE WHEN NOT %s THEN 'UNKNOWN_EXTERNAL'
                             WHEN generation=2 OR next_try>=deadline THEN 'FAILED'
                             ELSE 'RETRY_WAIT' END,
                  retry_at=CASE WHEN %s AND generation<2 AND next_try<deadline THEN next_try END
                FROM decision WHERE tenant=%s AND name=%s AND expires<=t RETURNING state''',
                        (confirmed_unsent is True, confirmed_unsent is True, *key))
            row = cur.fetchone()
            return row and row[0]

    def cancel(self, name):
        with self._transaction() as cur:
            cur.execute('''UPDATE queue_v1.job SET state='CANCELLED',worker=NULL,
                           expires=NULL,retry_at=NULL WHERE tenant=%s AND name=%s
                           AND state IN ('PLANNED','RETRY_WAIT','RUNNING')''',
                        (self._tenant, _ref(name)))
            return cur.rowcount == 1
