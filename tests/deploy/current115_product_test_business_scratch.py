"""Protected customer-only business scratch, exact current115 archive.
Independent root operator and test-only approval; source pins empty.
No START, owner manifest, hold, claim, receipt or provider.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Network
import fcntl,json,os,re,stat,subprocess,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding,ProductTestCanonicalBinding,reviewer_policy_inputs,BIND_PURPOSE,SCOPE,PLAN,PURPOSE,PROFILE,DB_HOST
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,need,canonical,digest,private_net,private_ip
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,INSTALLER,INSTALLER_TREE
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE
from current115_product_test_native_scratch import inspect_resource,owned,no_ports,cmd,protected_read,write,LABEL
from customer_current115_native_backup_restore_ci import verified_record,stopped_cluster,archive_manifest
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_BUSINESS_SCRATCH_PINS=(("tests/deploy/current115_product_test_business_operator.py","0aa2e4a87f83c2b17266a58270b8413ec3be9b26"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_canonical_session_witness.py","824e10e0cecaab1a16917dfd2cddea3414fe9663"),
    ("tests/deploy/current115_product_test_canonical_customer_browser_child.py","f141590b0474c5d49cef5f0585a4dea3697777b4"),
    ("tests/deploy/current115_product_test_business_scratch_supervisor.py","1ec83200a3611ec2d75c78cbc35bebe1c32bac09"),
    ("tests/deploy/test_current115_product_test_business_scratch_source.py","c86d914c85534f3de3716d6f4e18ff0235025087"),
    ("docs/review/current115-product-test-customer-only-business-scratch-20261226.md","932f268e5371037be0817f60028bc892afd588df"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile","0f679153c3215109d83b3ab1652ea4c1efabe675"),
    ("deploy/smarton/customer-current115-product-canonical-test/Dockerfile","f1a5cab5a20f87fa8dd7b26217a3621a52d61e7b"),
    ("deploy/smarton/customer-current115-product-canonical-test/entry.py","dca7eec534ebcc73eb711dd13119612238796d33"),
    ("deploy/smarton/compose.customer-current115-product-test-canonical-customer.yaml","3c9930404b49d26896feddbf680ed124028cf08d"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_business_roles.py","59eb0895a81aa6e2f86ef9af6ad3fae873df216b"),
    ("internal/runtime/current115_product_test_canonical_customer.py","8e1bbea9461465469d68349fb89096001b51583c"),
    ("tests/deploy/current115_product_test_canonical_customer_browser.py","f713a472577099f015a3e2fdf10872a86a20dfa3"),
    ("tests/deploy/test_current115_product_test_canonical_customer_source.py","94391b043afb4c930ed8dee1e882137c50c682c6"),
    ("docs/review/current115-product-test-canonical-customer-binding-20261226.md","ab466fd7712b5e55880668e6bcf648109df8cff2"),
    ("tests/deploy/current115_product_test_active_scope_contract.py","bac1b09d292102a1b005691da79e749400975698"),
    ("tests/deploy/current115_product_test_intent.py","1412041f23c68feb99917da302dc5ca60dfa424e"),
    ("tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
    ("internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("internal/auth/oidc_callback.py","4af75a78553654c50c4b11d95b148ca29dfc3660"),
    ("internal/auth/oidc_challenge.py","a78904b954b074e003d07fa2e1fc3798f63793cc"),
    ("internal/auth/session.py","b53c9eb44eaa599cbaa09bb0bee10a950baf2958"),
    ("internal/runtime/customer_strategy_request.py","86682b087fca45e2db0e5a7747a1faf06de63cd6"),
    ("internal/runtime/railway_mtls_customer.py","3d3c85d5947449f2e08ce7bd7d33113d4e4d2357"),
    ("internal/runtime/railway_customer_db_params.py","723e7117d069556be83e9c6bc099ac763894cc61"),
    ("internal/contracts/service.py","08cce87e8f005abb21d04cae9fb2b81cf8b1b02b"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_native_browser.py","306eebd632a55757dbd53131ac0957b52a425492"),
    ("tests/deploy/current115_native_reviewer_e2e_host.py","ce9ebc90b3075a9409ac936fb676cc7154e52631"),
    ("deploy/smarton/customer-current115-product-test-native-idp/entry.sh","30d3d94669efa8d5113868dece43534480ecd62a"),
    ("deploy/smarton/customer-current115-product-test-native-idp/Dockerfile","a52a33fb1931b7b1017c3611db0bad52110788c2"),
    ("deploy/smarton/customer-current115-product-test-native-idp/smarton-product-review-test-realm.json","7e792e688219fdb2d05da416b7c4db48e463c8f5"),
    ("tests/deploy/customer_prospective115_host_compose_ci.py","c0c939435354e711cdde74543ca5be6b4f8734bd"),
    ("tests/deploy/customer_current115_native_backup_restore_ci.py","189c432f576f47a851368f39d9fef0f9be94bc43"),
    ("deploy/smarton/compose.customer-prospective115-peer-review.yaml","3c1e4dfbbe9434b045e67db16575ca65451ac846"),
    ("Dockerfile.railway-customer-mtls","1007070e532dc8667d5940c3372169358f27add3"),
    ("deploy/smarton/requirements.customer.txt","5fe701f16fa7b8e4bd1370eb861caeaa4779af4e"),
    ("tests/deploy/test_current115_product_test_business_failure_diagnostic.py","6a0e5a40353fc4d14a55d45728b7398ae57fb6de"),
    ("docs/review/current115-product-test-customer-only-business-failure-diagnostic-20261226.md","eeafc55f9d968729cb0e00199d6908568402227b"),
    ("tests/deploy/current115_native_reviewer_browser_child.py","9822a86d0cd278950e1adbe41eb48dc5d4ff4e22"),
    ("tests/deploy/test_current115_product_test_customer_startup_diagnostic.py","d9b9939add3c22a2831a786ee58bf1ab7bda836b"),
    ("docs/review/current115-product-test-customer-startup-diagnostic-20261226.md","9ca1428fe65ab0afd50201048902a72a5ef02b24"),
    ("tests/deploy/current115_product_test_readiness_catalog.py","6fb2bf85c2f5b531012bfd8c3a9f28b278993ec3"),
    ("docs/review/current115-product-test-rpc-readiness-diagnostic-20261226.md","e05391b825ca4ff89ec40612d5fd5aa96e1f8b9a"),
    ("tests/deploy/test_current115_product_test_issuer_dn_compat.py","e64498d13cd59faf83ed41cb72cbdaf92246c37f"),
    ("docs/review/current115-product-test-issuer-dn-compat-20261226.md","c049fad5858b9cab7782068e3ffc9580a9648a82"),)
BUSINESS_LABEL="smarton.scratch.product-test-business"
OPERATOR_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_OPERATOR_V1"
SIGN_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_SIGNATURE_V1\0"
SHARED_POLICY="tests/deploy/current115_product_test_active_scope_contract.py"
SHARED_POLICY_BLOB="bac1b09d292102a1b005691da79e749400975698"
SCHEMA="smarton_openai_a14_corrected_dormant_prospective_boundary"
ACTORS=("smarton_admin","snapshot_seed","snapshot_owner","customer_strategy_limit_admin")
NETWORK_ROLES=("customer_strategy_requester","oidc_challenge_runtime","session_issuer","session_resolver","session_revoker")
SCRATCH_FIELDS=frozenset(("source_container_id","source_volume","source_image_id","source_archive_sha","target_container_id","target_volume","target_image_id","network_id","network_name","private_cidr","db_ip","customer_business_ip","reviewer_business_ip","cluster_identifier","journal_sha","plan_sha","approval_mount_sha"))
ERROR_CATEGORIES=frozenset(("guard_hold","assertion","timeout","os_error","value_error","key_error","other"))
ERRNO_CATEGORIES=frozenset(("not_os_error","EACCES","ENOENT","EPERM","EEXIST","ELOOP","EIO","ENOTDIR","other"))
def failure_category(exc):
    import errno
    from internal.runtime.current115_product_test_native_identity import Hold
    if isinstance(exc,Hold):cat="guard_hold"
    elif isinstance(exc,AssertionError):cat="assertion"
    elif isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):cat="timeout"
    elif isinstance(exc,OSError):cat="os_error"
    elif isinstance(exc,KeyError):cat="key_error"
    elif isinstance(exc,ValueError):cat="value_error"
    else:cat="other"
    err={errno.EACCES:"EACCES",errno.ENOENT:"ENOENT",errno.EPERM:"EPERM",errno.EEXIST:"EEXIST",errno.ELOOP:"ELOOP",errno.EIO:"EIO",errno.ENOTDIR:"ENOTDIR"}.get(exc.errno,"other") if isinstance(exc,OSError) else "not_os_error"
    return cat,err
POLICY_DIAGNOSTIC_STAGES=frozenset(("policy_verify","policy_catalog","policy_empty","policy_membership","policy_queuegrant","policy_principal","policy_limit","policy_retirement","policy_final"))
def guard():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_BUSINESS_SCRATCH_PINS))
    for p,want in REVIEWED_BUSINESS_SCRATCH_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def sha_scratch(v):
    need(type(v) is dict and set(v)==SCRATCH_FIELDS)
    raw=json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return digest(raw)
def literal(v):
    need(type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,96}",v) is not None)
    return "'"+v+"'"
def verify_runtime_live(scratch,token,customer_container=None):
    need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    runtime="smarton-product-business-"+token+"-runtime";r=inspect_resource("container",runtime);need(r is not None and r["Config"]["Labels"].get(BUSINESS_LABEL)==token and r["Id"]==scratch["target_container_id"] and r["Image"]==scratch["target_image_id"] and r["State"]["Running"] is True)
    no_ports(r);nets=r["NetworkSettings"]["Networks"];need(set(nets)=={scratch["network_name"]} and nets[scratch["network_name"]]["IPAddress"]==scratch["db_ip"])
    need(any(x["Type"]=="volume" and x["Name"]==scratch["target_volume"] and x["Destination"]=="/var/lib/postgresql/data" for x in r["Mounts"]))
    n=inspect_resource("network",scratch["network_name"]);need(n["Labels"].get(BUSINESS_LABEL)==token and n["Id"]==scratch["network_id"] and n["Internal"] is True)
    actual={x["Name"]:x["IPv4Address"].split("/")[0] for x in (n.get("Containers") or {}).values()}
    want={runtime:scratch["db_ip"]}
    if customer_container is not None:want[customer_container]=scratch["customer_business_ip"]
    need(actual==want and business_catalog(runtime)==(scratch["cluster_identifier"],scratch["journal_sha"],scratch["plan_sha"]))
    return True
def role_sql(db,actor,q,*,ok=True):
    need(actor in ACTORS and type(db) is str and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}-(policy|runtime)",db) is not None)
    r=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtq","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c",q],capture_output=True,timeout=10)
    need((r.returncode==0)==ok);return r.stdout.decode("ascii").strip()
def switch_peer(db,actor):
    need(actor in ACTORS and db.endswith("-policy"))
    for name,text in (("pg_hba.conf","local smarton "+actor+" peer map=product_test_policy_peer\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"),("pg_ident.conf","product_test_policy_peer postgres "+actor+"\n")):
        q=subprocess.run(["docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/'+name+'"'],input=text.encode("ascii"),capture_output=True,timeout=5);need(q.returncode==0)
    cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
    import time
    until=time.time()+8
    while time.time()<until:
        q=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c","SELECT current_user||'|'||session_user||'|'||(inet_client_addr() IS NULL)::text||'|'||current_setting('listen_addresses')"],capture_output=True,timeout=3)
        if q.returncode==0 and q.stdout.decode().strip()==actor+"|"+actor+"|true|":break
        time.sleep(.1)
    else:need(False)
    role_sql(db,"snapshot_owner" if actor=="smarton_admin" else "smarton_admin","SELECT 1",ok=False)
def read_only(db,q):
    return role_sql(db,"smarton_admin","BEGIN READ ONLY; SET LOCAL statement_timeout='1000ms'; "+q+"; ROLLBACK")
def business_catalog(db):
    ident=read_only(db,"SELECT system_identifier::text FROM pg_control_system()")
    plan=read_only(db,"SELECT plan_sha256 FROM "+SCHEMA+".marker")
    journal=read_only(db,"SELECT count(*)::text||'|'||encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM "+SCHEMA+".journal")
    need(re.fullmatch(r"[0-9]{19,20}",ident) is not None and plan==PLAN and journal.startswith("230|") and re.fullmatch(r"[a-f0-9]{64}",journal[4:]) is not None)
    return ident,journal[4:],plan
def zero_execution(db):
    # Actual canonical tables, no direct request seed/history insertion.
    q="SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job)||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt_grant)||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)"
    need(read_only(db,q)=="0|0|0|0|0|0")
def read_request(db,binding,expected):
    need(type(binding) is ProductTestCanonicalBinding and expected in (0,1));v=binding.record()
    count=read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_request")
    need(count==str(expected));zero_execution(db)
    if expected:
        q="SELECT count(*) FROM snapshot_v1.customer_strategy_request WHERE tenant_id="+literal(v["tenant"])+" AND subject="+literal(v["actors"]["customer_subject"])+" AND request_key="+literal(v["request_key"])
        need(read_only(db,q)=="1")
    return True
@dataclass(frozen=True,slots=True,repr=False)
class IndependentCustomerOnlyApproval:
    binding:ProductTestCanonicalBinding
    scratch_sha:str
    approved_until:int
    operator_signature_sha:str
def verify_operator_packet(*,raw,signature,public,expected_public_sha,binding,scratch,now):
    # No caller-shaped request authority: exact detached independently signed
    # root packet compared to current verified protected binding and scratch.
    need(type(binding) is ProductTestCanonicalBinding and type(raw) is bytes and 0<len(raw)<=8192 and type(signature) is bytes and len(signature)==64 and type(public) is bytes and len(public)==32 and digest(public)==expected_public_sha)
    v=json.loads(raw.decode("ascii"));need(raw==canonical(v) and set(v)=={"purpose","binding_sha","scratch_sha","native_approval_sha","approved_until","customer_request_only","owner_start","claim","product_receipt","provider"})
    rec=binding.record();need(v["purpose"]==OPERATOR_PURPOSE and v["binding_sha"]==binding.digest and v["scratch_sha"]==sha_scratch(scratch)==rec["scratch_identity_commitment_sha"] and v["native_approval_sha"]==binding.native.digest)
    need(v["customer_request_only"] is True and v["owner_start"] is v["claim"] is v["product_receipt"] is v["provider"] is False and type(v["approved_until"]) is int and now<v["approved_until"]<=rec["expires_at"])
    Ed25519PublicKey.from_public_bytes(public).verify(signature,SIGN_DOMAIN+raw)
    return IndependentCustomerOnlyApproval(binding,v["scratch_sha"],v["approved_until"],digest(signature))
def customer_policy_sql(binding,until):
    """Exact previously accepted canonical setup, no START or request seed."""
    need(type(binding) is ProductTestCanonicalBinding and type(until) is int and until<=binding.record()["expires_at"])
    v=binding.record();t=literal(v["tenant"]);s=literal(v["actors"]["customer_subject"]);owner=literal(v["actors"]["owner_actor"])
    tenant="INSERT INTO snapshot_v1.tenant VALUES("+t+"); INSERT INTO snapshot_v1.membership VALUES("+t+","+s+",'viewer',true),("+t+","+owner+",'customer_strategy_owner',true)"
    queue="BEGIN; SELECT set_config('smarton.tenant',"+t+",true); INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES("+t+","+s+",true,to_timestamp("+str(until)+")); COMMIT"
    policy="BEGIN; SELECT set_config('smarton.tenant',"+t+",true); INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',"+t+","+owner+"); COMMIT"
    limit="SELECT snapshot_v1.set_customer_strategy_limit(1,1,to_timestamp("+str(until)+"))"
    return (tenant,queue,policy,limit)
def apply_customer_only_policy(db,*,binding,scratch,packet_raw,packet_signature,public,expected_public_sha,diagnostic=None):
    def stage(v):
        if diagnostic is not None:diagnostic(v)
    stage("policy_verify");guard();approval=verify_operator_packet(raw=packet_raw,signature=packet_signature,public=public,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,now=int(time.time()))
    need(sha_scratch(scratch)==approval.scratch_sha and int(time.time())<approval.approved_until and db.endswith("-policy"))
    stage("policy_catalog");b=approval.binding;v=b.record();need(business_catalog(db)==(v["business_cluster"],v["profile_journal_sha"],PLAN))
    stage("policy_empty");need(read_request(db,b,0))
    need(read_only(db,"SELECT (SELECT count(*) FROM snapshot_v1.tenant)||'|'||(SELECT count(*) FROM snapshot_v1.membership)||'|'||(SELECT count(*) FROM snapshot_v1.queue_grant)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_limit)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_principal)")=="0|0|0|0|0")
    tenant,queue,policy,limit=customer_policy_sql(b,approval.approved_until)
    stage("policy_membership");role_sql(db,"smarton_admin",tenant)
    stage("policy_queuegrant")
    try:
        role_sql(db,"smarton_admin","GRANT CONNECT ON DATABASE smarton TO snapshot_seed");switch_peer(db,"snapshot_seed");need(int(time.time())<approval.approved_until);role_sql(db,"snapshot_seed",queue)
    finally:switch_peer(db,"smarton_admin");role_sql(db,"smarton_admin","REVOKE CONNECT ON DATABASE smarton FROM snapshot_seed")
    stage("policy_principal")
    try:
        switch_peer(db,"snapshot_owner");need(int(time.time())<approval.approved_until);role_sql(db,"snapshot_owner",policy)
    finally:switch_peer(db,"smarton_admin")
    stage("policy_limit")
    try:
        role_sql(db,"smarton_admin","GRANT CONNECT ON DATABASE smarton TO customer_strategy_limit_admin");switch_peer(db,"customer_strategy_limit_admin");need(int(time.time())<approval.approved_until);need(role_sql(db,"customer_strategy_limit_admin",limit)=="1")
    finally:switch_peer(db,"smarton_admin");role_sql(db,"smarton_admin","REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_limit_admin")
    stage("policy_retirement");t=literal(v["tenant"]);s=literal(v["actors"]["customer_subject"]);o=literal(v["actors"]["owner_actor"])
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id="+t+" AND subject="+s+" AND active")=="1")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE tenant_id="+t+" AND actor="+o+" AND duty='POLICY'")=="1")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='START'")=="0")
    need(read_only(db,"SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id="+t+" AND max_open=1 AND max_day=1 AND set_by="+o)=="1")
    need(read_only(db,"SELECT count(*) FROM pg_authid WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")=="2")
    need(read_only(db,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    stage("policy_final");need(read_request(db,b,0));return True
