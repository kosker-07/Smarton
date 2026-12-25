"""Actual PG16 canonical maps/receipts and durable full-round status; no provider or queue writes."""
import os
from pathlib import Path
from psycopg import sql
import customer_strategy_specialist_dag_case as dag
from internal.runtime.full_round_coordination import FullRoundCoordinator
ROOT=Path(__file__).resolve().parents[2]
def main():
 assert os.getenv("SMARTON_FULL_ROUND_DISPOSABLE")=="yes"
 f=dag.main(setup_only=True);admin=f["admin"];cn=f["connect"];t,s,k=f["tenant"],f["subject"],f["request"]
 checks=set()
 def check(name,ok):
  assert name not in checks and ok,name
  checks.add(name);print("PASS "+name,flush=True)
 media=os.getenv("SMARTON_FULL_ROUND_MEDIA")=="yes"
 if media:
  with admin() as c:
   for role in ("media_gateway_runtime","media_budget_reserver"):
    c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
   c.execute("SET LOCAL ROLE snapshot_owner")
   c.execute((ROOT/"internal/db/higgsfield_media_gateway.proposal.sql").read_text(),prepare=False);c.commit()
   c.execute((ROOT/"internal/db/customer_strategy_media_dag_v1.proposal.sql").read_text(),prepare=False);c.commit()
  with cn(dag.ROLE_OWNER) as c:
   check("actual_media_owner_policy",c.execute("SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,clock_timestamp()+interval '10 minutes')",(s,k)).fetchone()==(True,))
  with cn(dag.ROLE_START) as c:
   check("actual_media_canonical_plan",c.execute("SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(s,k)).fetchone()==("PLANNED",))
 with admin() as c:
  c.execute("CREATE ROLE customer_strategy_full_round_reader LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL")
  c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO customer_strategy_full_round_reader").format(sql.Identifier(dag.DB)))
  c.commit();c.execute((ROOT/"internal/db/full_round_coordination_v1.proposal.sql").read_text(),prepare=False);c.commit()
  pin=c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid='snapshot_v1.full_round_tick()'::regprocedure").fetchone()[0]
  before=c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall()
  check("no_raw_reader_acl",c.execute("SELECT NOT has_table_privilege('customer_strategy_full_round_reader','snapshot_v1.queue_job','SELECT') AND NOT has_table_privilege('customer_strategy_full_round_reader','snapshot_v1.artifact_receipt','SELECT')").fetchone()==(True,))
 def tick():
  with cn("customer_strategy_full_round_reader") as c:return c.execute("SELECT snapshot_v1.full_round_tick()").fetchone()[0]
 check("default_off",tick() is None)
 coordinator=FullRoundCoordinator(lambda:cn("customer_strategy_full_round_reader"),expected_database=dag.DB,body_sha256=pin,enabled=True)
 check("adapter_default_off",FullRoundCoordinator(lambda:cn("customer_strategy_full_round_reader"),expected_database=dag.DB,body_sha256=pin).tick() is None)
 check("adapter_absent_binding",coordinator.tick() is None)
 with cn("snapshot_owner") as c:
  c.execute("INSERT INTO snapshot_v1.full_round_binding VALUES('customer_strategy_full_round_reader',%s,%s,%s,'synthetic-owner',clock_timestamp()+interval '10 minutes')",(t,s,k))
 a=tick();m={x["role"]:x for x in a}
 check("all_sixteen_distinct",len(a)==16 and len(m)==16)
 check("initial_five_exact_independent",all(m[r]["state"]=="EXACT_DRAFT_ACCEPTED" for r in ("GM","A01","A02","A13","A14")))
 check("eight_still_existing_authority",all(m[r]["state"]=="WAIT_EXISTING_AUTHORITY" for r in ("A03","A06","A07","A08","A09","A10","A11","A12")))
 check("media_current_gate_HOLD",all(m[r]["state"]==("MEDIA_EXECUTION_HOLD" if media else "MEDIA_ADMISSION_HOLD") and ((m[r]["job"]=="md1-"+k+"-"+r) if media else m[r]["job"] is None) for r in ("A04","A05")))
 check("A15_no_fake_agent",m["A15"]["verified"]==5 and m["A15"]["required"]==15)
 check("acyclic_copy_media_dependencies",m["A03"]["dependency"]=="A06_MATERIALIZED" and m["A04"]["dependency"]=="A06" and m["A05"]["dependency"]=="A04+A06")
 check("same_round_idempotent",tick()==a)
 summary=coordinator.tick()
 check("adapter_exact_status_and_next_gates",summary is not None and len(summary.roles)==16 and not summary.live_ready and
  set(summary.next_actions)=={"CHECK_A06_MATERIALIZED_COPY_BEFORE_A03",("CHECK_EXISTING_MEDIA_RIGHTS_AND_CUSTODY_GATES" if media else "CHECK_EXISTING_MEDIA_OWNER_PLAN"),"CHECK_EXISTING_QUEUE_AND_SOURCE_GATES"})
 with admin() as c:
  check("one_durable_snapshot",c.execute("SELECT count(*) FROM snapshot_v1.full_round_journal").fetchone()==(1,))
  check("canonical_queue_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall()==before)
  c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject='fixture-independent-A15'",(t,))
 z={x["role"]:x for x in tick()}
 check("revoked_review_not_counted",z["GM"]["state"]=="ACCEPTANCE_UNVERIFIED" and z["A15"]["verified"]==0)
 with admin() as c:
  check("changed_round_journaled",c.execute("SELECT count(*) FROM snapshot_v1.full_round_journal").fetchone()==(2,))
  check("no_provider_rows",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)").fetchone()==(0,0))
 with cn("snapshot_owner") as c:c.execute("INSERT INTO snapshot_v1.full_round_revocation(reader_login) VALUES('customer_strategy_full_round_reader')")
 check("owner_revoke_blocks",tick() is None)
 check("adapter_revocation_blocks",coordinator.tick() is None)
 print("FULL_ROUND_RESULT "+str(len(checks))+" unique PG16 checks PASS; roles=16 observed, media=HOLD, external=0 paid=0 actual_customer=false production=false synthetic_parent_history=true",flush=True)
if __name__=="__main__":main()
