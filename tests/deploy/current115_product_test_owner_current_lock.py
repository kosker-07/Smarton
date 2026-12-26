"""Fixed root peer row-lock witness for an isolated fresh request.
Read/lock only; no mutation. PostgreSQL requires READ WRITE transaction
mode for row locks; no DML or authority changes are executed. Never log
row/context values. All callers are independently gated test processes.
"""
from contextlib import contextmanager
from tests.deploy.current115_product_test_continued_diagnostic import mark
from pathlib import Path
import os,re,select,subprocess,time
from tests.deploy.current115_product_test_business_scratch import literal,SCRATCH_FIELDS,sha_scratch,BUSINESS_LABEL,business_catalog
from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
def need(ok):
    if ok is not True:raise ValueError("owner/current locked witness HOLD")
def lock_sql(binding):
    need(type(binding) is ProductTestCanonicalBinding)
    v=binding.record();t=literal(v["tenant"]);s=literal(v["actors"]["customer_subject"]);o=literal(v["actors"]["owner_actor"]);k=literal(v["request_key"])
    return """BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL lock_timeout='1000ms';
SET LOCAL statement_timeout='5000ms';
SET LOCAL idle_in_transaction_session_timeout='40s';
SELECT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||"""+t+""",0));
SELECT 1 FROM snapshot_v1.customer_strategy_request r
JOIN snapshot_v1.customer_strategy_principal p ON p.tenant_id=r.tenant_id AND p.duty='POLICY' AND p.actor="""+o+""" AND p.active
JOIN snapshot_v1.membership m ON m.tenant_id=r.tenant_id AND m.subject=p.actor AND m.member_role='customer_strategy_owner' AND m.active
JOIN snapshot_v1.queue_grant q ON q.tenant_id=r.tenant_id AND q.subject=r.subject AND q.active
JOIN snapshot_v1.customer_strategy_limit l ON l.tenant_id=r.tenant_id AND l.set_by=p.actor AND l.max_open=1 AND l.max_day=1
WHERE r.tenant_id="""+t+" AND r.subject="+s+" AND r.request_key="+k+""" AND r.valid_until>clock_timestamp()
AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run u WHERE (u.tenant_id,u.subject,u.request_key)=(r.tenant_id,r.subject,r.request_key))
AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))
FOR SHARE OF r,p,m,q,l NOWAIT;
\\echo PRODUCT_TEST_OWNER_CURRENT_LOCKED
"""
def _line(process,deadline):
    remaining=deadline-time.monotonic();need(remaining>0 and bool(select.select([process.stdout],[],[],remaining)[0]))
    row=process.stdout.readline(256);need(row.endswith(b"\n") and len(row)<=128);return row
@contextmanager
def locked_original_request(runtime,binding,scratch):
    mark("request_lock_open")
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes")
    need(type(runtime) is str and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}-runtime",runtime) is not None and type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and set(scratch)==SCRATCH_FIELDS and sha_scratch(scratch)==binding.record()["scratch_identity_commitment_sha"])
    token=runtime.split("-")[-2];r=inspect_resource("container",runtime)
    need(r is not None and r["Id"]==scratch["target_container_id"] and r["Image"]==scratch["target_image_id"] and r["Config"]["Labels"].get(BUSINESS_LABEL)==token and r["State"]["Running"] is True);no_ports(r)
    need(business_catalog(runtime)==(scratch["cluster_identifier"],scratch["journal_sha"],scratch["plan_sha"]))
    p=subprocess.Popen(["docker","exec","-i","-u","postgres",runtime,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-d","smarton","-U","smarton_admin"],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
    try:
        p.stdin.write(lock_sql(binding).encode("ascii"));p.stdin.flush()
        end=time.monotonic()+8
        mark("request_lock_ready")
        need(_line(p,end)==b"t\n" and _line(p,end)==b"1\n" and _line(p,end)==b"PRODUCT_TEST_OWNER_CURRENT_LOCKED\n" and p.poll() is None)
        def still_locked():
            mark("request_lock_recheck")
            need(p.poll() is None);p.stdin.write(b"SELECT 1;\n\\echo PRODUCT_TEST_OWNER_CURRENT_LOCK_LIVE\n");p.stdin.flush()
            end=time.monotonic()+5
            need(_line(p,end)==b"1\n" and _line(p,end)==b"PRODUCT_TEST_OWNER_CURRENT_LOCK_LIVE\n" and p.poll() is None)
            return True
        yield still_locked
    finally:
        if p.poll() is None:
            try:p.stdin.write(b"ROLLBACK;\n\\q\n");p.stdin.flush();p.stdin.close();p.wait(timeout=5)
            except Exception:p.kill();p.wait(timeout=5)
        for f in (p.stdin,p.stdout):
            if f is not None and not f.closed:f.close()
