"""Bounded durable strategy draft queue; trusted server callers only.

Each invocation owns a fresh dedicated connection. No model/provider invokes.
Only trusted reconciliation may attest 'not_sent'; all ambiguous outcomes are
terminal UNKNOWN_EXTERNAL until a later reviewed reconciliation design.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import re
from internal.contracts.service import Context, Submission, Response, JOB_STATES, MAX_SAFE_COUNT

_KEY=re.compile(r"[A-Za-z0-9_-]{1,64}")
_SHA=re.compile(r"[a-f0-9]{64}")
_AUTH="""EXISTS(SELECT 1 FROM snapshot_v1.membership m JOIN snapshot_v1.queue_grant g
 ON (m.tenant_id,m.subject)=(g.tenant_id,g.subject)
 WHERE m.tenant_id=%s AND m.subject=%s AND m.active AND g.active
 AND g.expires_at>statement_timestamp())"""
_STATUS_AUTH="""EXISTS(SELECT 1 FROM snapshot_v1.membership m JOIN snapshot_v1.queue_grant g
 ON (m.tenant_id,m.subject)=(g.tenant_id,g.subject)
 WHERE m.tenant_id=%s AND m.subject=%s AND m.active AND m.member_role='viewer'
 AND g.active AND g.expires_at>statement_timestamp())"""
_WHERE="tenant_id=%s AND subject=%s AND request_key=%s"

def _label(x): return type(x) is str and 0<len(x)<=256 and bool(x.strip()) and '\x00' not in x
def _key(x): return type(x) is str and bool(_KEY.fullmatch(x))

@dataclass(frozen=True)
class Lease:
    generation: int

@dataclass(frozen=True,repr=False)
class ClaimedJob:
    key: str
    lease: Lease

@dataclass(frozen=True,repr=False)
class SweepResult:
    failed: int
    unknown_external: int

class QueueStorageError(RuntimeError):
    """Fixed code, no DB diagnostics."""

class PostgresQueue:
    def __init__(self, connect, review_connect):
        self._connect=connect
        self._review_connect=review_connect
        self._worker_only=False
        self._review_only=False

    @classmethod
    def for_worker(cls, connect):
        """Explicit runtime-only queue; no review credentials or review path."""
        if cls is not PostgresQueue or not callable(connect):
            raise ValueError("queue_worker_configuration")
        result=cls(connect,None)
        result._worker_only=True
        return result

    @classmethod
    def for_reviewer(cls, review_connect):
        """Explicit review-only queue; no worker credentials or claim path."""
        if cls is not PostgresQueue or not callable(review_connect):
            raise ValueError("queue_reviewer_configuration")
        result=cls(None,review_connect)
        result._review_only=True
        return result

    @contextmanager
    def _tx(self, tenant, review=False, *, read_only=False):
        if not _label(tenant): raise ValueError("tenant")
        if review and self._worker_only: raise QueueStorageError("review_unavailable")
        if not review and self._review_only: raise QueueStorageError("runtime_unavailable")
        try:
            with (self._review_connect if review else self._connect)() as conn:
                expected="queue_reviewer" if review else "queue_runtime"
                if conn.autocommit is not False or conn.info.transaction_status.name!="IDLE":
                    raise QueueStorageError("connection")
                conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY" if read_only else
                             "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                conn.execute("SET LOCAL search_path=pg_catalog,snapshot_v1")
                row=conn.execute("""SELECT current_user,session_user,
                    nullif(current_setting('smarton.tenant',true),''),
                    r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,
                    r.rolinherit,r.rolreplication,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid),
                    pg_my_temp_schema()=0,
                    current_setting('transaction_isolation'),current_setting('transaction_read_only')
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                if row!=(expected,expected,None,False,False,False,False,False,False,True,True,"read committed","on" if read_only else "off"): raise QueueStorageError("connection")
                conn.execute("SET LOCAL statement_timeout='5s'")
                conn.execute("SET LOCAL lock_timeout='3s'")
                conn.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
                yield conn
        except QueueStorageError: raise
        except Exception: raise QueueStorageError("queue_transaction") from None

    @staticmethod
    def _ready_role(conn, review):
        # Both service identities must possess exactly the intended mutation columns.
        # Runtime readiness is not a substitute for deploy-time catalog verification.
        tables=("queue_job","queue_event","queue_grant")
        for table in tables:
            relation="snapshot_v1."+table
            if conn.execute("""SELECT row_security_active(%s) AND
                c.relrowsecurity AND c.relforcerowsecurity AND
                has_schema_privilege(current_user,'snapshot_v1','USAGE') AND
                NOT has_schema_privilege(current_user,'snapshot_v1','CREATE') AND
                has_table_privilege(current_user,%s,'SELECT') AND NOT
                (has_table_privilege(current_user,%s,'INSERT') OR
                 has_table_privilege(current_user,%s,'UPDATE') OR
                 has_table_privilege(current_user,%s,'DELETE') OR
                 has_table_privilege(current_user,%s,'TRUNCATE'))
                FROM pg_catalog.pg_class c WHERE c.oid=to_regclass(%s)""",
                (relation,relation,relation,relation,relation,relation,relation)).fetchone()!=(True,):
                return False
            insert={"tenant_id","subject","request_key","revision","state"} if table=="queue_event" else (
                {"tenant_id","subject","request_key","predecessor","deadline"} if table=="queue_job" and not review else set())
            update=({"state","revision","reviewer"} if review else
                {"state","revision","generation","lease_owner","lease_until","retry_at","producer","draft_sha256"}) if table=="queue_job" else set()
            rows=conn.execute("""SELECT a.attname,
                has_column_privilege(current_user,%s,a.attname,'INSERT'),
                has_column_privilege(current_user,%s,a.attname,'UPDATE')
                FROM pg_catalog.pg_attribute a WHERE a.attrelid=to_regclass(%s)
                AND a.attnum>0 AND NOT a.attisdropped""",(relation,relation,relation)).fetchall()
            if ({name for name,i,_ in rows if i}!=insert or {name for name,_,u in rows if u}!=update):
                return False
        return conn.execute("""SELECT
            snapshot_v1.recovery_is_open() AND
            row_security_active('snapshot_v1.membership') AND
            has_column_privilege(current_user,'snapshot_v1.membership','tenant_id','SELECT') AND
            has_column_privilege(current_user,'snapshot_v1.membership','subject','SELECT') AND
            has_column_privilege(current_user,'snapshot_v1.membership','active','SELECT') AND
            NOT has_any_column_privilege(current_user,'snapshot_v1.membership','UPDATE') AND
            NOT has_any_column_privilege(current_user,'snapshot_v1.membership','INSERT') AND
            NOT has_table_privilege(current_user,'snapshot_v1.membership','DELETE') AND
            EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
            WHERE c.conrelid='snapshot_v1.queue_job'::regclass AND c.conname='queue_event_required'
                AND c.condeferrable AND c.condeferred AND c.convalidated AND c.contype='f'
                AND c.confrelid='snapshot_v1.queue_event'::regclass
                AND c.conkey=ARRAY[1,2,3,7,6]::smallint[]
                AND c.confkey=ARRAY[1,2,3,4,5]::smallint[])""").fetchone()==(True,)

    def ready(self):
        try:
            for review in ((False,) if self._worker_only else (True,) if self._review_only else (False,True)):
                with self._tx("readiness",review=review) as conn:
                    if not self._ready_role(conn,review): return False
            return True
        except QueueStorageError: return False

    @staticmethod
    def _event(conn, tenant, subject, key, row):
        revision,state=row
        conn.execute("""INSERT INTO snapshot_v1.queue_event
           (tenant_id,subject,request_key,revision,state) VALUES (%s,%s,%s,%s,%s)""",
           (tenant,subject,key,revision,state))

    def status(self, context):
        if (type(context) is not Context or context.mfa is not True or context.can_submit is not True
                or not _label(context.tenant) or not _label(context.subject)):
            return Response(403)
        tenant,subject=context.tenant,context.subject
        with self._tx(tenant) as conn:
            # Canonical 011+ always requires the shared recovery barrier
            # lock (READ WRITE transaction required by SELECT FOR SHARE).
            # No business-row mutation; missing or closed gate fails closed.
            # Fresh policy and aggregate share one READ COMMITTED statement
            # snapshot. Explicit tenant/subject scope is in addition to RLS.
            # No row identities, job payloads, spend or provider metadata.
            if conn.execute("""SELECT row_security_active('snapshot_v1.membership')
                AND row_security_active('snapshot_v1.queue_grant')
                AND row_security_active('snapshot_v1.queue_job')""").fetchone()!=(True,):
                return Response(503)
            row=conn.execute("""WITH recovery_scope AS MATERIALIZED (
                SELECT snapshot_v1.recovery_is_open() AS gate_open
              ), queue_scope AS (
                SELECT r.gate_open, CASE WHEN r.gate_open THEN """+_STATUS_AUTH+""" ELSE false END AS granted
                FROM recovery_scope r
              )
              SELECT a.gate_open,a.granted,count(j.request_key),
                count(j.state) FILTER(WHERE j.state='PLANNED'),
                count(j.state) FILTER(WHERE j.state='RUNNING'),
                count(j.state) FILTER(WHERE j.state='REVIEW_PENDING'),
                count(j.state) FILTER(WHERE j.state='ACCEPTED'),
                count(j.state) FILTER(WHERE j.state='RETRY_WAIT'),
                count(j.state) FILTER(WHERE j.state='FAILED'),
                count(j.state) FILTER(WHERE j.state='UNKNOWN_EXTERNAL')
              FROM queue_scope a LEFT JOIN snapshot_v1.queue_job j
                ON a.gate_open AND a.granted AND j.tenant_id=%s AND j.subject=%s
              GROUP BY a.gate_open,a.granted""",(tenant,subject,tenant,subject)).fetchone()
            if row is None or len(row)!=10 or type(row[0]) is not bool or type(row[1]) is not bool:
                return Response(503)
            if not row[0]:
                return Response(503)
            if not row[1]:
                return Response(403)
            if any(type(n) is not int or not 0<=n<=MAX_SAFE_COUNT for n in row[2:]):
                return Response(503)
            # An unexpected state (including null due to catalog drift)
            # must not disappear from the aggregate as a false zero.
            if row[2]!=sum(row[3:]):
                return Response(503)
            return Response(200,{"counts":dict(zip(JOB_STATES,row[3:]))})

    def submit(self, context, key, *, predecessor=None):
        if (type(context) is not Context or context.mfa is not True or context.can_submit is not True
                or not _label(context.tenant) or not _label(context.subject) or not _key(key)
                or (predecessor is not None and (not _key(predecessor) or predecessor==key))):
            return Submission.DENIED
        tenant,subject=context.tenant,context.subject
        with self._tx(tenant) as conn:
            # Statement-snapshot admission-point query: only active membership + explicit grant.
            if conn.execute("SELECT "+_AUTH,(tenant,subject)).fetchone()!=(True,):
                return Submission.DENIED
            if predecessor is not None and conn.execute("SELECT 1 FROM snapshot_v1.queue_job WHERE "+_WHERE,(tenant,subject,predecessor)).fetchone() is None:
                return Submission.DENIED   # Forward/cyclic edges unsupported by design.
            row=conn.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,predecessor,deadline)
                SELECT %s,%s,%s,%s,statement_timestamp()+interval '5 minutes' WHERE """+_AUTH+"""
                ON CONFLICT(tenant_id,subject,request_key) DO NOTHING RETURNING revision,state""",
                (tenant,subject,key,predecessor,tenant,subject)).fetchone()
            if row is None:
                if conn.execute("SELECT "+_AUTH,(tenant,subject)).fetchone()!=(True,): return Submission.DENIED
                existing=conn.execute("SELECT predecessor FROM snapshot_v1.queue_job WHERE "+_WHERE,(tenant,subject,key)).fetchone()
                return Submission.DUPLICATE if existing==(predecessor,) else Submission.DENIED
            self._event(conn,tenant,subject,key,row)
        return Submission.COMMITTED

    def claim(self, tenant, subject, key, worker, seconds=30):
        if not (_label(subject) and _key(key) and _label(worker) and type(seconds) is int and 1<=seconds<=60): raise ValueError("claim")
        with self._tx(tenant) as conn:
            row=conn.execute("""UPDATE snapshot_v1.queue_job AS j SET state='RUNNING',revision=revision+1,
                generation=generation+1,lease_owner=%s,lease_until=least(deadline,statement_timestamp()+(%s*interval '1 second')),retry_at=NULL
                WHERE j.tenant_id=%s AND j.subject=%s AND j.request_key=%s
                AND j.state IN ('PLANNED','RETRY_WAIT') AND generation<2 AND deadline>statement_timestamp()
                AND (retry_at IS NULL OR retry_at<=statement_timestamp())
                AND (predecessor IS NULL OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job p
                  WHERE (p.tenant_id,p.subject,p.request_key)=(j.tenant_id,j.subject,j.predecessor) AND p.state='ACCEPTED'))
                AND """+_AUTH+" RETURNING revision,state,generation",
                (worker,seconds,tenant,subject,key,tenant,subject)).fetchone()
            if row is None:return None
            self._event(conn,tenant,subject,key,row[:2])
            result=Lease(row[2])
        return result

    def dispatch(self,tenant,subject,worker,*,limit=1,seconds=30):
        """Claim a bounded batch for a trusted, already authenticated worker.

        Only metadata is returned; no model, provider, or execution callback.
        Never retry an uncertain transaction: reconcile committed lease state.
        """
        if not (_label(tenant) and _label(subject) and _label(worker)
                and type(limit) is int and 1<=limit<=8
                and type(seconds) is int and 1<=seconds<=60):
            raise ValueError("dispatch")
        with self._tx(tenant) as conn:
            rows=conn.execute("""WITH candidates AS (
              SELECT j.tenant_id,j.subject,j.request_key,j.revision
              FROM snapshot_v1.queue_job j WHERE j.tenant_id=%s AND j.subject=%s
              AND j.state IN ('PLANNED','RETRY_WAIT') AND j.generation<2
              AND j.deadline>statement_timestamp()
              AND (j.retry_at IS NULL OR j.retry_at<=statement_timestamp())
              AND (j.predecessor IS NULL OR EXISTS(
                 SELECT 1 FROM snapshot_v1.queue_job p
                 WHERE (p.tenant_id,p.subject,p.request_key)=(j.tenant_id,j.subject,j.predecessor)
                   AND p.state='ACCEPTED'))
              AND """+_AUTH+"""
              ORDER BY j.created_at,j.request_key LIMIT %s FOR UPDATE OF j SKIP LOCKED
            )
            UPDATE snapshot_v1.queue_job j SET state='RUNNING',revision=j.revision+1,
                 generation=j.generation+1,lease_owner=%s,
                 lease_until=least(j.deadline,statement_timestamp()+(%s*interval '1 second')),
                 retry_at=NULL FROM candidates c
            WHERE (j.tenant_id,j.subject,j.request_key,j.revision)=(c.tenant_id,c.subject,c.request_key,c.revision)
            RETURNING j.request_key,j.revision,j.state,j.generation""",
            (tenant,subject,tenant,subject,limit,worker,seconds)).fetchall()
            result=[]
            for key,revision,state,generation in rows:
                self._event(conn,tenant,subject,key,(revision,state))
                result.append(ClaimedJob(key,Lease(generation)))
        return tuple(result)

    def sweep(self,tenant,subject,*,limit=16):
        """Bounded trusted scheduler cleanup for exactly one tenant/subject.

        Expired running leases are UNKNOWN_EXTERNAL; no blind retry. Jobs
        with expired deadline, revoked grant, or terminal failed dependency
        cannot be executed. Review-pending drafts are not accepted implicitly.
        """
        if not (_label(tenant) and _label(subject) and type(limit) is int and 1<=limit<=32):
            raise ValueError("sweep")
        with self._tx(tenant) as conn:
            rows=conn.execute("""WITH candidates AS (
              SELECT j.tenant_id,j.subject,j.request_key,j.revision,j.state
              FROM snapshot_v1.queue_job j WHERE j.tenant_id=%s AND j.subject=%s
              AND ((j.state='RUNNING' AND j.lease_until<=statement_timestamp()) OR
                   (j.state IN ('PLANNED','RETRY_WAIT','REVIEW_PENDING') AND
                    (j.deadline<=statement_timestamp() OR NOT ("""+_AUTH+""") OR
                      (j.state IN ('PLANNED','RETRY_WAIT') AND EXISTS(
                        SELECT 1 FROM snapshot_v1.queue_job p
                        WHERE (p.tenant_id,p.subject,p.request_key)=(j.tenant_id,j.subject,j.predecessor)
                          AND p.state IN ('FAILED','UNKNOWN_EXTERNAL'))))))
              ORDER BY j.deadline,j.request_key LIMIT %s FOR UPDATE OF j SKIP LOCKED
            )
            UPDATE snapshot_v1.queue_job j SET
                state=CASE WHEN c.state='RUNNING' THEN 'UNKNOWN_EXTERNAL' ELSE 'FAILED' END,
                revision=j.revision+1,lease_owner=NULL,lease_until=NULL,retry_at=NULL,
                producer=NULL,draft_sha256=NULL
            FROM candidates c
            WHERE (j.tenant_id,j.subject,j.request_key,j.revision)=(c.tenant_id,c.subject,c.request_key,c.revision)
            RETURNING j.request_key,j.revision,j.state""",
            (tenant,subject,tenant,subject,limit)).fetchall()
            for key,revision,state in rows:
                self._event(conn,tenant,subject,key,(revision,state))
            result=SweepResult(sum(state=="FAILED" for _,_,state in rows),
                               sum(state=="UNKNOWN_EXTERNAL" for _,_,state in rows))
        return result

    def finish(self, tenant, subject, key, worker, generation, digest):
        if not (_label(subject) and _key(key) and _label(worker) and type(generation) is int and 1<=generation<=2
                and type(digest) is str and _SHA.fullmatch(digest)): raise ValueError("finish")
        with self._tx(tenant) as conn:
            row=conn.execute("""UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,
                producer=%s,draft_sha256=%s,lease_owner=NULL,lease_until=NULL
                WHERE """+_WHERE+""" AND state='RUNNING' AND lease_owner=%s AND generation=%s AND lease_until>statement_timestamp()
                AND """+_AUTH+" RETURNING revision,state",
                (worker,digest,tenant,subject,key,worker,generation,tenant,subject)).fetchone()
            if row is None:return False
            self._event(conn,tenant,subject,key,row)
        return True

    def reconcile(self, tenant, subject, key, generation, observation):
        if not (_label(subject) and _key(key) and type(generation) is int and 1<=generation<=2
                and observation in ("not_sent","unknown")): raise ValueError("reconcile")
        with self._tx(tenant) as conn:
            row=conn.execute("""UPDATE snapshot_v1.queue_job SET
                state=CASE WHEN %s='unknown' THEN 'UNKNOWN_EXTERNAL'
                    WHEN generation>=2 OR deadline<=statement_timestamp()+interval '1 second' THEN 'FAILED'
                    ELSE 'RETRY_WAIT' END,
                retry_at=CASE WHEN %s='not_sent' AND generation<2 AND deadline>statement_timestamp()+interval '1 second'
                    THEN statement_timestamp()+interval '1 second' ELSE NULL END,
                revision=revision+1,lease_owner=NULL,lease_until=NULL
                WHERE """+_WHERE+""" AND state='RUNNING' AND generation=%s AND lease_until<=statement_timestamp()
                RETURNING revision,state""",
                (observation,observation,tenant,subject,key,generation)).fetchone()
            if row is None:return False
            self._event(conn,tenant,subject,key,row)
        return True

    def accept(self, tenant, subject, key, reviewer, digest):
        # Reviewer identity must come from a separately verified internal reviewer,
        # not the caller or artifact. No self-review and exact artifact only.
        if not (_label(subject) and _key(key) and _label(reviewer) and type(digest) is str and _SHA.fullmatch(digest)): raise ValueError("review")
        with self._tx(tenant,review=True) as conn:
            row=conn.execute("""UPDATE snapshot_v1.queue_job SET state='ACCEPTED',revision=revision+1,reviewer=%s
                WHERE """+_WHERE+""" AND state='REVIEW_PENDING' AND producer<>%s AND draft_sha256=%s AND deadline>statement_timestamp() AND """+_AUTH+" RETURNING revision,state""",
                (reviewer,tenant,subject,key,reviewer,digest,tenant,subject)).fetchone()
            if row is None:return False
            self._event(conn,tenant,subject,key,row)
        return True
