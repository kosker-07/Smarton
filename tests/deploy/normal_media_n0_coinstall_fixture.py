"""Separate disposable co-install after verified historical 115 terminal.

Existing exact peer fixture + existing dormant media overlays + existing
owner/password and canonical recovery fixture prerequisites. N0 only. This
does not update the historical loader or reclassify the post-terminal catalog
as 115 accepted; pre-existing media/other schema recovery gaps remain explicit.
"""
from hashlib import sha1
from pathlib import Path
import json,os
ROOT=Path(__file__).resolve().parents[2]
PINS={
 "tests/deploy/customer_strategy_openai_a14_corrected_dormant_install_peer_ci.py":"ca1fcd11f4b4c65af7a3419c4b27acd2964a43af",
 "tests/deploy/specialist_115_additive_probe.py":"86410a717934d7a023733bca28d899422f8f43eb",
 "internal/db/owner_password_v1.sql":"39f465d6915a4fe7cb0e3b18f55efe4177a6e534",
 "internal/db/owner_recovery_gate_v1.proposal.sql":"a4aa2f89d564d8cd6b46c8bf70379e98aef0311d",
 "internal/db/higgsfield_media_gateway.proposal.sql":"1a5ef1c65375a04170b21df830f2d690bd28989e",
 "internal/db/customer_strategy_media_dag_v1.proposal.sql":"951d1c093b976945dc77fe7b4b5ed7fa770183d9",
 "internal/db/customer_strategy_media_execution_v1.proposal.sql":"5245117e856767af13d68e8e6e4c02f0b927f270",
 "internal/db/customer_strategy_media_copy_handoff_v1.proposal.sql":"dffc160d8ffcd3f2efc91014d4dc60f42490c2fd",
 "internal/db/customer_strategy_normal_media_n0.proposal.sql":"af63208ae9707a40741f635a0575fdbc9f46131f",
 "internal/db/customer_strategy_normal_media_n0_down.proposal.sql":"845f8799aa836f805ab354b79e5c66cbc122de41",
 "tests/deploy/normal_media_n0_probe.py":"84ebf082444df963bdce261ef4d0bd93e5143409",
}
def pin(path):
    raw=(ROOT/path).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()==PINS[path],path
    return raw
def run(*,admin_sql,owner_sql,apply_owner_sql,check):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_NORMAL_MEDIA_N0_ONLY")=="yes"
    assert admin_sql("SELECT current_database()")=="smarton"
    assert owner_sql("SELECT current_user||'|'||session_user")=="snapshot_owner|snapshot_owner"
    check("n0_coinstall_preceding_media_empty",admin_sql("""SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_media_job)+(SELECT count(*) FROM snapshot_v1.customer_strategy_media_policy)
      +(SELECT count(*) FROM media_v1.account)+(SELECT count(*) FROM media_v1.credential)+(SELECT count(*) FROM media_v1.launch)
      +(SELECT count(*) FROM media_v1.operation)+(SELECT count(*) FROM media_v1.hold)+(SELECT count(*) FROM media_v1.canonical_asset)""")=="0")
    check("n0_coinstall_preceding_customer_and_provider_empty",admin_sql("""SELECT (SELECT count(*) FROM snapshot_v1.tenant)+(SELECT count(*) FROM snapshot_v1.customer_session)
      +(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.role_attempt)""")=="0")
    check("n0_coinstall_exact_missing_owner_recovery_prerequisite",admin_sql("""SELECT to_regnamespace('owner_password_v1') IS NULL
      AND to_regprocedure('snapshot_v1.write_recovery_gate()') IS NULL
      AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname='owner_password_runtime')
      AND EXISTS(SELECT FROM pg_roles WHERE rolname='recovery_operator')""")=="t")
    # Exact existing canonical role is excluded by historical 115 loader.
    # Existing owner/recovery fixture prerequisite only: no password, no DB
    # CONNECT, no new provider/business login; no operational role activation.
    admin_sql("CREATE ROLE owner_password_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL")
    check("n0_coinstall_existing_owner_role_dormant",admin_sql("""SELECT rolpassword IS NULL AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication)
      AND NOT has_database_privilege(oid,'smarton','CONNECT') AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      FROM pg_authid r WHERE rolname='owner_password_runtime'""")=="t")
    # Snapshot existing product function bodies and owners/ACL. Existing
    # recovery source creates two gate helpers; it must not rewrite any
    # pre-existing media/strategy/credential function.
    query="""SELECT coalesce(jsonb_object_agg(n.nspname||'.'||p.oid::regprocedure::text,
      jsonb_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)),'{}')::text
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN('snapshot_v1','media_v1','profile_v1')"""
    before=json.loads(admin_sql(query))
    for path in ("internal/db/owner_password_v1.sql","internal/db/owner_recovery_gate_v1.proposal.sql"):
        pin(path);apply_owner_sql(path)
    after=json.loads(admin_sql(query))
    check("n0_coinstall_existing_function_pins_unchanged",all(after.get(k)==v for k,v in before.items()) and len(after)==len(before)+2)
    check("n0_coinstall_exact_recovery_open",admin_sql("SELECT snapshot_v1.recovery_is_open() AND to_regprocedure('snapshot_v1.write_recovery_gate()') IS NOT NULL")=="t")
    check("n0_coinstall_owner_password_no_enrollment",admin_sql("SELECT (SELECT count(*) FROM owner_password_v1.credential)+(SELECT count(*) FROM owner_password_v1.active_session WHERE digest IS NOT NULL)")=="0")
    check("n0_coinstall_existing_media_recovery_gap_not_hidden",admin_sql("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='media_v1' AND c.relkind='r'
      AND NOT EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid=c.oid AND x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()') AND x.tgenabled='O')""")=="6")
    print("NORMAL_MEDIA_N0_COINSTALL_SCOPE previous_media_recovery_gap=6 full_recovery_ready=false historical_115_reclassified=false",flush=True)
    from tests.deploy.normal_media_n0_probe import run as probe
    probe(admin_sql=admin_sql,owner_sql=owner_sql,apply_owner_sql=apply_owner_sql,check=check)
    check("n0_coinstall_final_media_provider_zero",admin_sql("""SELECT (SELECT count(*) FROM media_v1.account)+(SELECT count(*) FROM media_v1.credential)+(SELECT count(*) FROM media_v1.launch)
      +(SELECT count(*) FROM media_v1.operation)+(SELECT count(*) FROM media_v1.hold)+(SELECT count(*) FROM media_v1.canonical_asset)+(SELECT count(*) FROM snapshot_v1.production_dispatch)""")=="0")
    check("n0_coinstall_owner_role_still_dormant",admin_sql("""SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname='owner_password_runtime'""")=="t")
def patch():
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_NORMAL_MEDIA_N0_ONLY")=="yes"
    for path in PINS:pin(path)
    path="tests/deploy/customer_strategy_openai_a14_corrected_dormant_install_peer_ci.py"
    p=ROOT/path;s=pin(path).decode()
    mark="            specialist_115_additive_probe.inspect(sql,m.ADMIN,check,apply_sql)"
    assert s.count(mark)==1
    # Test-only runtime hook after verified historical terminal; never edit
    # checked-in original source or adopt this post-terminal state.
    s=s.replace(mark,mark+"""
            if os.getenv("SMARTON_NORMAL_MEDIA_N0_ONLY")=="yes":
                from tests.deploy.normal_media_n0_coinstall_fixture import run as n0
                active_actor=[m.ADMIN]
                def switch(actor):
                    if active_actor[0]!=actor:
                        hba(actor);active_actor[0]=actor
                def admin_sql(q):
                    switch(m.ADMIN);return sql(m.ADMIN,q)
                def owner_sql(q):
                    switch(m.OWNER);return sql(m.OWNER,q)
                def apply_owner_sql(path):
                    switch(m.OWNER)
                    return cmd("docker","exec","-i","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",m.OWNER,"-f","-",data=(ROOT/path).read_bytes())
                n0(admin_sql=admin_sql,owner_sql=owner_sql,apply_owner_sql=apply_owner_sql,check=check)
                switch(m.ADMIN)""")
    p.write_text(s)
if __name__=="__main__":patch()
