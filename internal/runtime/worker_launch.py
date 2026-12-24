"""Fail-closed executable worker process, no arbitrary plugin or credential logging."""
import os,signal
from threading import Event
from pathlib import Path
from internal.runtime.worker import QueueWorker, WorkerScope, Tick

_SECRET_ROOT=Path("/run/secrets")
_REQUIRED_FILES=("smarton-queue-runtime-dsn","smarton-queue-reviewer-dsn","smarton-role-attempt-dsn","smarton-provider-authorization","smarton-a13-promotion-writer-dsn","smarton-a13-projection-writer-dsn")
class WorkerUnavailable(RuntimeError):pass

def create_worker():
    # Fixed production integration is deliberately not shipped until 014's
    # independently accepted authority and actual artifact content store exist.
    # No environment-controlled module imports, fixture flags or fake ready.
    try:
        if os.environ.get("SMARTON_WORKER_ENABLE")!="authorized" or os.environ.get("SMARTON_A13_PROJECTION_COLLECT_ENABLE")!="authorized" or os.environ.get("SMARTON_A13_SOURCE_ENABLE")!="1":raise ValueError("disabled")
        scope=WorkerScope(os.environ["SMARTON_WORKER_TENANT"],os.environ["SMARTON_WORKER_SUBJECT"],os.environ["SMARTON_WORKER_ACTOR"])
        if any(k.startswith("PG") for k in os.environ):raise ValueError("overrides")
        paths={name:_SECRET_ROOT/name for name in _REQUIRED_FILES}
        if any(not p.is_file() for p in paths.values()):raise ValueError("secret reference")
        from internal.runtime.worker_authority import create_authorized_worker
        worker=create_authorized_worker(scope,paths)
        if type(worker) is not QueueWorker:raise ValueError("composition")
        return worker
    except Exception:raise WorkerUnavailable("worker authority unavailable") from None

def main():
    stop=Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    signal.signal(signal.SIGINT,lambda *_:stop.set())
    try:
        worker=create_worker()
        result=worker.run(stop)
    except WorkerUnavailable:
        print("worker: HOLD (authority unavailable)",flush=True)
        return 78
    if result in (Tick.HOLD,Tick.NOT_PROMOTED):
        print("worker: HOLD (unconfirmed work)",flush=True)
        return 78
    return 0

if __name__=="__main__":raise SystemExit(main())
