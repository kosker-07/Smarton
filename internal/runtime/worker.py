"""Persistent single-scope worker. No provider is enabled by this module."""
from dataclasses import dataclass
from enum import Enum
import re
from threading import Event
from internal.queue.postgres import PostgresQueue, ClaimedJob
from internal.skills.role_execution import ExecutionKey, ExecutionResult, State, RoleExecutionCoordinator

_ID=re.compile(r"[A-Za-z0-9_-]{1,64}",re.ASCII)
def _label(value):return type(value) is str and 0<len(value)<=256 and bool(value.strip()) and "\0" not in value
@dataclass(frozen=True,repr=False)
class WorkerScope:
    tenant:str
    subject:str
    actor:str
    def __post_init__(self):
        if not (_label(self.tenant) and type(self.subject) is str and _ID.fullmatch(self.subject)
                and type(self.actor) is str and _ID.fullmatch(self.actor)):
            raise ValueError("worker_scope")

class Tick(Enum):
    IDLE="IDLE"
    REVIEW_PENDING="REVIEW_PENDING"
    HOLD="HOLD"
    NOT_PROMOTED="NOT_PROMOTED"

class QueueWorker:
    """Trusted composition, exact scoped queue and one lease at a time.

    ready() must prove production authorization and private artifact store
    readiness; coordinator_for(key) constructs a server-owned role execution
    coordinator from current lease and 014 authority (not model/user DTO).
    receipt_confirmed(key,digest) must independently establish committed
    exact content/receipt, not simply acknowledge an inferred digest.
    Atomic production promotion replaces the two legacy calls with one verified transaction.
    A15 is separate: this worker never calls queue.accept.
    """
    def __init__(self,queue,scope,*,ready,coordinator_for,receipt_confirmed=None,atomic_promote=None,job_key=None,authorized_claim=None,projection_collect=None):
        if type(queue) is not PostgresQueue or type(scope) is not WorkerScope or not all(
            callable(x) for x in (ready,coordinator_for)) or (callable(receipt_confirmed)==callable(atomic_promote)) or (receipt_confirmed is not None and not callable(receipt_confirmed)) or (atomic_promote is not None and not callable(atomic_promote)):
            raise ValueError("worker_configuration")
        if job_key is not None and (type(job_key) is not str or not _ID.fullmatch(job_key)):raise ValueError("worker_job")
        if authorized_claim is not None and (not callable(authorized_claim) or job_key is None or atomic_promote is None):raise ValueError("worker claim")
        if projection_collect is not None and (not callable(projection_collect) or atomic_promote is None or authorized_claim is None):raise ValueError("worker projection")
        self._projection_collect=projection_collect
        self._authorized_claim=authorized_claim
        self._job_key=job_key
        self._queue=queue;self._scope=scope;self._ready=ready
        self._coordinator=coordinator_for;self._receipt=receipt_confirmed;self._promote=atomic_promote
    def tick(self):
        s=self._scope
        try:
            if self._ready() is not True or self._queue.ready() is not True:return Tick.HOLD
            self._queue.sweep(s.tenant,s.subject,limit=16)
            # Recheck prerequisite after sweep. Claim only one job, no
            # prefetch of leases that cannot execute within the deadline.
            if self._ready() is not True:return Tick.HOLD
            if self._job_key is None:
                claims=self._queue.dispatch(s.tenant,s.subject,s.actor,limit=1,seconds=60)
            else:
                lease=self._authorized_claim() if self._authorized_claim is not None else self._queue.claim(s.tenant,s.subject,self._job_key,s.actor,seconds=60)
                claims=() if lease is None else (ClaimedJob(self._job_key,lease),)
            if claims==():return Tick.IDLE
            if type(claims) is not tuple or len(claims)!=1 or type(claims[0]) is not ClaimedJob:return Tick.HOLD
            claim=claims[0]
            key=ExecutionKey(s.tenant,s.subject,claim.key,s.actor,claim.lease.generation)
            if self._ready() is not True:return Tick.HOLD
            coordinator=self._coordinator(key)
            if type(coordinator) is not RoleExecutionCoordinator:return Tick.HOLD
            result=coordinator.execute(key)
            if type(result) is not ExecutionResult or result.state is not State.REVIEW_PENDING:return Tick.NOT_PROMOTED
            # 012 stores only a digest. Never promote a digest-only attempt
            # to customer review unless the exact content receipt is durable.
            digest=result.output_sha256
            if type(digest) is not str or not re.fullmatch("[a-f0-9]{64}",digest):return Tick.HOLD
            if self._promote is not None:
                if self._promote(key,digest) is not True:return Tick.NOT_PROMOTED
                # The review-pending queue+receipt is already durable. A
                # collection failure cannot undo it or retry a model call.
                # Supervisor may explicitly re-collect that exact private
                # key via the separate no-provider command.
                if self._projection_collect is not None and self._projection_collect(key) is not True:return Tick.HOLD
                return Tick.REVIEW_PENDING
            if self._receipt(key,digest) is not True:return Tick.NOT_PROMOTED
            if not self._queue.finish(s.tenant,s.subject,key.job_id,s.actor,key.lease_generation,digest):return Tick.HOLD
            return Tick.REVIEW_PENDING
        except Exception:
            # An ambiguous claim/finish is never retried; lease expiry and
            # authoritative sweep reconcile as UNKNOWN_EXTERNAL.
            return Tick.HOLD
    def run(self,stop,*,poll_seconds=5):
        if type(stop) is not Event or type(poll_seconds) is not int or not 1<=poll_seconds<=30:
            raise ValueError("worker_loop")
        while not stop.is_set():
            result=self.tick()
            # Hold rather than continually claiming more jobs after uncertain
            # execution or missing artifact evidence. Supervisor must diagnose.
            if result in (Tick.HOLD,Tick.NOT_PROMOTED):return result
            # The authorized production plan owns one exact job. Once its
            # collection succeeds, finish this process cleanly instead of
            # turning a completed review into a false HOLD on the next poll.
            if result is Tick.REVIEW_PENDING and self._projection_collect is not None:return result
            stop.wait(poll_seconds)
        return Tick.IDLE
