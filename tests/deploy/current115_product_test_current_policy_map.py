"""Exact proposed disposable proof RLS map, never applied by this module.

Rows selected only by immutable protected product-test scope. This is a
reviewable predicate map, not an operational policy installer. Existing
historical policies untouched. No direct table access/role grant. Future
FOR UPDATE policies (row locks only) require WITH CHECK(false), separate
independent review, measured old catalog restoration and scratch retirement.
"""
from dataclasses import dataclass
from types import MappingProxyType
from tests.deploy.current115_product_test_profile_compiler import TEST_SCOPE_SCHEMA

_SCOPE=TEST_SCOPE_SCHEMA+".proof_scope()"
_GUARD="session_user='customer_strategy_metadata_review_service' AND "+_SCOPE+" IS NOT NULL"
def value(name):
    return "("+_SCOPE+"->>'"+name+"')"
def num(name):
    return value(name)+"::bigint"
def _eq(table,col,field,numeric=False):
    return table+"."+col+"="+(num(field) if numeric else value(field))
def _base(table,subject=True):
    v=_eq(table,"tenant_id","tenant_id")
    if subject:v+=" AND "+_eq(table,"subject","subject")
    return v
def _request(table):
    return _base(table)+" AND "+_eq(table,"request_key","request_key")
def _job(table,gen=None):
    v=_base(table)+" AND "+_eq(table,"job_id","job_id")
    if gen:v+=" AND "+_eq(table,gen,"generation",True)
    return v
def _req_job(table):
    return _request(table)+" AND "+_eq(table,"job_id","job_id")
@dataclass(frozen=True,slots=True)
class RowPolicy:
    predicate:str
    row_lock:bool=False
def _row(predicate,row_lock=False):
    return RowPolicy("("+_GUARD+") AND ("+predicate+")",row_lock)

# Invalid/revoked rows in the exact bound scope must remain visible to the
# fixed proof; don't predicate on active/valid/current status to hide them.
m={}
for table in ("customer_strategy_manifest","customer_strategy_request","customer_strategy_run"):
    m[table]=_row(_request(table),True)
m["customer_strategy_run_job"]=_row(_request("customer_strategy_run_job"))
# Five exact deterministic job keys. The run-job map reader sees ALL mapped
# rows for the exact parent request, so an invalid/extra mapping fails guard.
m["queue_job"]=_row(_base("queue_job")+" AND queue_job.request_key IN (SELECT snapshot_v1.customer_strategy_stage_key("+value("request_key")+",stage) FROM (VALUES ('A01'),('A02'),('A13'),('A14'),('GM')) fixed(stage))",True)
m["customer_strategy_manifest_a01_prepared"]=_row(_req_job("customer_strategy_manifest_a01_prepared"),True)
m["customer_strategy_manifest_gate_binding"]=_row(_request("customer_strategy_manifest_gate_binding"))
m["customer_strategy_manifest_used"]=_row(_request("customer_strategy_manifest_used"))
m["customer_strategy_manifest_revoked"]=_row(_request("customer_strategy_manifest_revoked"))
m["customer_strategy_principal"]=_row(_base("customer_strategy_principal",False)+" AND customer_strategy_principal.duty IN ('POLICY','START')",True)
m["membership"]=_row(_base("membership",False)+" AND membership.subject IN ("+",".join(value(x) for x in ("subject","owner_actor","operator_actor","worker_actor","configuration_reviewer_actor"))+")",True)
for table,field in (("customer_strategy_run_policy","run_policy_version"),("customer_strategy_limit","limit_version")):
    m[table]=_row(_base(table,False)+" AND "+table+".version>="+num(field))
m["queue_grant"]=_row(_base("queue_grant"),True)
for table,gen in (("role_attempt","lease_generation"),("role_attempt_grant","lease_generation"),("production_provider_approval","lease_generation")):
    m[table]=_row(_job(table,gen),True)
m["manifest_launch_approval"]=_row(_job("manifest_launch_approval"),True)
m["manifest_launch_observed"]=_row(_job("manifest_launch_observed"),True)
m["manifest_launch_revoked"]=_row(_job("manifest_launch_revoked"))
m["managed_openai_a01_review_binding"]=_row(_req_job("managed_openai_a01_review_binding"),True)
for table in ("managed_openai_review_configuration","managed_openai_review_config_revoked"):
    m[table]=_row(_base(table,False)+" AND "+_eq(table,"configuration_sha","configuration_sha"))
# The exact signed manifest is itself protected by the scoped row map. The
# fixed proof only uses reference/generation/cap existence, not cipher bytes.
m["customer_api_vault"]=_row(_base("customer_api_vault",False)+" AND EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest bound WHERE (bound.tenant_id,bound.subject,bound.request_key)=("+value("tenant_id")+","+value("subject")+","+value("request_key")+") AND (customer_api_vault.key_ref,customer_api_vault.generation)=(bound.envelope->'A01'->>'credential_ref',(bound.envelope->'A01'->>'credential_generation')::bigint))",True)
for table in ("a01_hold_approval","a01_hold_binding"):
    m[table]=_row(_job(table,"generation"),True)
for table in ("reservation","outbox"):
    m[table]=_row(_base(table,False)+" AND "+_eq(table,"request_key","reservation_id"),True)
m["a01_public_approval"]=_row(_job("a01_public_approval","generation"))
for table in ("a01_public_snapshot","a01_public_revocation"):
    m[table]=_row(_base(table)+" AND EXISTS(SELECT FROM snapshot_v1.a01_public_approval bound WHERE (bound.tenant_id,bound.subject,bound.job_id,bound.generation,bound.receipt_id)=("+value("tenant_id")+","+value("subject")+","+value("job_id")+","+num("generation")+","+table+".receipt_id))")
for table in ("manifest_broker_binding","production_dispatch","production_usage_receipt"):
    m[table]=_row(_job(table))
POLICY_MAP=MappingProxyType(m)

def review_policy_text():
    """Static source proposal only; never run or grant anything."""
    lines=[]
    for table,p in POLICY_MAP.items():
        lines.append("CREATE POLICY product_test_current_read ON snapshot_v1."+table+" FOR SELECT TO snapshot_owner USING ("+p.predicate+");")
        if p.row_lock:
            lines.append("CREATE POLICY product_test_current_lock_only ON snapshot_v1."+table+" FOR UPDATE TO snapshot_owner USING ("+p.predicate+") WITH CHECK(false);")
    return "\n".join(lines)
