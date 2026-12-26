"""Separate continued-only initial fresh synthetic business entitlement.
Original customer-only packet, native/owner/reviewer/operation TTL and
archived START gate remain unchanged. Only new empty scratch q/l initial
rights use independently signed entitlement; no update, renewal, claim or
provider, and no real customer.
"""
import json,os,time
from internal.runtime.current115_product_test_native_identity import need,digest
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_business_scratch import guard,verify_operator_packet,sha_scratch,business_catalog,read_request,read_only,literal,role_sql,switch_peer,PLAN
from tests.deploy.current115_product_test_business_entitlement import BusinessEntitlement,verify_business_entitlement
def _continued_initial_policy_sql(binding,entitlement):
    """Exact initial role SQL; only separately signed q/l horizon differs."""
    need(type(binding) is ProductTestCanonicalBinding and type(entitlement) is BusinessEntitlement and entitlement.binding_sha==binding.digest)
    until=entitlement.entitlement_until
    v=binding.record();t=literal(v["tenant"]);s=literal(v["actors"]["customer_subject"]);owner=literal(v["actors"]["owner_actor"])
    tenant="INSERT INTO snapshot_v1.tenant VALUES("+t+"); INSERT INTO snapshot_v1.membership VALUES("+t+","+s+",'viewer',true),("+t+","+owner+",'customer_strategy_owner',true)"
    queue="BEGIN; SELECT set_config('smarton.tenant',"+t+",true); INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES("+t+","+s+",true,to_timestamp("+str(until)+")); COMMIT"
    policy="BEGIN; SELECT set_config('smarton.tenant',"+t+",true); INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',"+t+","+owner+"); COMMIT"
    limit="SELECT snapshot_v1.set_customer_strategy_limit(1,1,to_timestamp("+str(until)+"))"
    return (tenant,queue,policy,limit)
def apply_continued_customer_policy(db,*,binding,scratch,packet_raw,packet_signature,entitlement_raw,entitlement_signature,public,expected_public_sha,diagnostic=None):
    def stage(v):
        if diagnostic is not None:diagnostic(v)
    stage("policy_verify");guard();need(os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes");approval=verify_operator_packet(raw=packet_raw,signature=packet_signature,public=public,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,now=int(time.time()))
    def verify_initial():
        return verify_business_entitlement(raw=entitlement_raw,signature=entitlement_signature,public=public,expected_sha=digest(entitlement_raw),expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,operation_packet=packet_raw,operation_signature=packet_signature,now=int(time.time()),initial=True)
    entitlement=verify_initial()
    need(sha_scratch(scratch)==approval.scratch_sha and int(time.time())<approval.approved_until and db.endswith("-policy"))
    stage("policy_catalog");b=approval.binding;v=b.record();need(business_catalog(db)==(v["business_cluster"],v["profile_journal_sha"],PLAN))
    stage("policy_empty");need(read_request(db,b,0))
    need(read_only(db,"SELECT (SELECT count(*) FROM snapshot_v1.tenant)||'|'||(SELECT count(*) FROM snapshot_v1.membership)||'|'||(SELECT count(*) FROM snapshot_v1.queue_grant)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_limit)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_principal)")=="0|0|0|0|0")
    tenant,queue,policy,limit=_continued_initial_policy_sql(b,entitlement)
    stage("policy_membership");role_sql(db,"smarton_admin",tenant)
    stage("policy_queuegrant")
    try:
        role_sql(db,"smarton_admin","GRANT CONNECT ON DATABASE smarton TO snapshot_seed");switch_peer(db,"snapshot_seed");need(int(time.time())<approval.approved_until and verify_initial()==entitlement);role_sql(db,"snapshot_seed",queue)
    finally:switch_peer(db,"smarton_admin");role_sql(db,"smarton_admin","REVOKE CONNECT ON DATABASE smarton FROM snapshot_seed")
    stage("policy_principal")
    try:
        switch_peer(db,"snapshot_owner");need(int(time.time())<approval.approved_until);role_sql(db,"snapshot_owner",policy)
    finally:switch_peer(db,"smarton_admin")
    stage("policy_limit")
    try:
        role_sql(db,"smarton_admin","GRANT CONNECT ON DATABASE smarton TO customer_strategy_limit_admin");switch_peer(db,"customer_strategy_limit_admin");need(int(time.time())<approval.approved_until and verify_initial()==entitlement);need(role_sql(db,"customer_strategy_limit_admin",limit)=="1")
    finally:switch_peer(db,"smarton_admin");role_sql(db,"smarton_admin","REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_limit_admin")
    stage("policy_retirement");t=literal(v["tenant"]);s=literal(v["actors"]["customer_subject"]);o=literal(v["actors"]["owner_actor"])
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id="+t+" AND subject="+s+" AND active AND expires_at=to_timestamp("+str(entitlement.entitlement_until)+")")=="1")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE tenant_id="+t+" AND actor="+o+" AND duty='POLICY'")=="1")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='START'")=="0")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id="+t+" AND max_open=1 AND max_day=1 AND set_by="+o+" AND valid_until=to_timestamp("+str(entitlement.entitlement_until)+")")=="1")
    need(read_only(db,"SELECT count(*) FROM pg_authid WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")=="2")
    need(read_only(db,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    stage("policy_final");need(read_request(db,b,0));return True
