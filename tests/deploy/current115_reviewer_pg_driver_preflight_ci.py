"""Dormant PG16 and ordinary native reviewer harness compatibility only.
No new identity/role/scope/grant/claim/provider/enrollment or production.
"""
import ast,importlib,inspect,json,os,re,sys
from pathlib import Path
import psycopg
import customer_current115_native_metadata_review_e2e_ci as e2e
from customer_prospective115_host_compose_ci import main,cmd
from current115_native_reviewer_e2e_host import REVIEWED_E2E_PINS
from tests.deploy.current115_metadata_admission_probe import snapshot
from current115_metadata_review_scope_host import _old_catalog

ROOT=Path(__file__).resolve().parents[2]
def require_probe():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.environ.get("SMARTON_REVIEWER_PG_DRIVER_PREFLIGHT_ONLY")=="yes"
    assert REVIEWED_E2E_PINS==()
def generated_claim():
    helper=ast.parse(e2e.launch_helper_source())
    bridge=next(n for n in helper.body if isinstance(n,ast.FunctionDef) and n.name=="bridge")
    body=[]
    for node in bridge.body[1:]:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ns" for t in node.targets):break
        body.append(node)
    assert all(not isinstance(x,ast.Expr) or not isinstance(x.value,ast.Call) for x in body)
    fn=ast.FunctionDef(name="generate",args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=body+[ast.Return(ast.Name("code",ast.Load()))],decorator_list=[],type_params=[])
    ns={"exact":e2e.exact,"swap":e2e.swap,"CLAIM":e2e.CLAIM,"CLAIM_BLOB":e2e.CLAIM_BLOB}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),"<pure-text-transform>","exec"),ns)
    source=ns["generate"]();compile(source,"<generated-native-claim-source>","exec")
    return source
def actual_panel(source):
    # Only exact generated class definition + its imports/constants, never
    # executing generated bridge or any fixture-specific activation.
    tree=ast.parse(source)
    selected=[]
    selected.extend(n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom)))
    selected.extend(n for n in tree.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="LOCAL_ROLES")
    selected.extend(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="Panel")
    assert sum(isinstance(n,ast.ClassDef) for n in selected)==1
    ns={"__file__":str(ROOT/e2e.CLAIM),"__name__":"isolated_native_panel_readonly_preflight"}
    exec(compile(ast.fix_missing_locations(ast.Module(body=selected,type_ignores=[])),"<exact-panel-definition-only>","exec"),ns)
    return ns["Panel"]
# Narrow import/signature contract of the new reviewed glue. Explicit
# imported names are resolved in the same current checkout; no calls made.
MODULES=("tests.deploy.current115_native_reviewer_e2e_host","tests.deploy.current115_native_reviewer_app_child",
 "tests.deploy.current115_native_reviewer_browser_child","tests.deploy.current115_native_metadata_reviewer_browser",
 "tests.deploy.current115_native_reviewer_issuer_operator","tests.deploy.current115_native_metadata_reviewer_activation",
 "tests.deploy.current115_metadata_review_scope_host","tests.deploy.current115_metadata_operator_setup",
 "tests.deploy.current115_metadata_independent_operator_process","tests.postgres.current115_metadata_review_ui_positive_hook",
 "internal.runtime.current115_metadata_reviewer_fixture_http","internal.runtime.current115_metadata_reviewer_native_identity",
 "internal.runtime.current115_metadata_reviewer_identity","internal.runtime.current115_metadata_application_repository",
 "internal.runtime.current115_metadata_ui_store_repository","internal.runtime.current115_metadata_review_action",
 "internal.runtime.current115_metadata_review_ui")
TARGETS={"ReviewerBinding","SyntheticRealmMaterial","compile_synthetic_realm","scratch_identity_db_plan","approval_from_fds",
 "prepare_protected_issuer_mount","cert","certificate_pin","native_policy_commitment",
 "prepare_operator_setup","invoke_independent_operator","register_review_scope","temporary_review_only_acl",
 "run_actual_native_review","registered_review_witness","write_registered_witness",
 "MetadataAllocationRepository","MetadataReviewerRepository","PostgresMetadataActionStore","MetadataReviewActionService",
 "NativeMetadataReviewUI","FixtureAuthTransactions","FixtureCodeExchange","ReviewerFixtureHTTP",
 "read_root_bound_projection","run_browser","CurrentScopeReady","BrowserPlan"}
def call_preflight(source):
    modules=[importlib.import_module(x) for x in MODULES]
    sources=[(m,inspect.getsource(m)) for m in modules]
    imported={};matched=[];dynamic=[];sql_count=0;sqlite_count=0
    for m,raw in sources:
        tree=ast.parse(raw);local={}
        for node in ast.walk(tree):
            if isinstance(node,ast.ImportFrom) and node.level==0 and node.module:
                for alias in node.names:
                    if alias.name in TARGETS:
                        target=getattr(importlib.import_module(node.module),alias.name)
                        local[alias.asname or alias.name]=target
        for name in TARGETS:
            if name not in local and hasattr(m,name):local[name]=getattr(m,name)
        for node in ast.walk(tree):
            if not isinstance(node,ast.Call):continue
            if isinstance(node.func,ast.Name) and node.func.id in local:
                name=node.func.id;obj=local[name]
                keywords={x.arg:None for x in node.keywords if x.arg is not None}
                unpack=[x.value for x in node.keywords if x.arg is None]
                # The child passes one fixed dict to constructors. Resolve
                # its key names statically, not credentials or value shapes.
                if unpack and len(unpack)==1 and isinstance(unpack[0],ast.Name) and unpack[0].id=="kwargs":
                    defs=[x.value for x in ast.walk(tree) if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="kwargs" for t in x.targets)]
                    if len(defs)==1 and isinstance(defs[0],ast.Call) and isinstance(defs[0].func,ast.Name) and defs[0].func.id=="dict":
                        assert all(x.arg is not None and x.arg not in keywords for x in defs[0].keywords)
                        keywords.update({x.arg:None for x in defs[0].keywords});unpack=[]
                if unpack or any(isinstance(x,ast.Starred) for x in node.args):
                    dynamic.append(m.__name__+":"+str(node.lineno)+":"+name);continue
                inspect.signature(obj).bind(*([None]*len(node.args)),**keywords)
                matched.append(m.__name__+":"+str(node.lineno)+":"+name)
            if not isinstance(node.func,ast.Attribute) or node.func.attr not in ("admin","invoke","execute"):continue
            offset=1 if node.func.attr=="invoke" else 0
            if len(node.args)<=offset or not isinstance(node.args[offset],ast.Constant) or not isinstance(node.args[offset].value,str):continue
            query=node.args[offset].value
            if not re.match(r"\s*(SELECT|WITH|INSERT|UPDATE|DELETE|SET|GRANT|REVOKE|CREATE|ALTER|DROP)\b",query,re.I):continue
            sql_count+=1
            parameters=len(node.args)>offset+1 or any(x.arg in ("args","params") for x in node.keywords)
            if m.__name__=="internal.runtime.current115_metadata_reviewer_fixture_http" and node.func.attr=="execute":
                # This module's c is its protected local SQLite auth store,
                # not a psycopg connection. Check its qmark dialect separately.
                sqlite_count+=1
                if parameters and len(node.args)>1 and isinstance(node.args[1],(ast.Tuple,ast.List)):
                    assert query.count("?")==len(node.args[1].elts),(m.__name__,node.lineno,"SQLite argument cardinality")
                continue
            if parameters:
                # Psycopg placeholder syntax only, and known literal tuple
                # size checked. Dynamic compositions remain explicitly out of scope.
                stripped=re.sub(r"%%|%[sbt]","",query)
                assert "%" not in stripped,(m.__name__,node.lineno,"literal percent in parameterized SQL")
                positional=node.args[offset+1] if len(node.args)>offset+1 else None
                if isinstance(positional,(ast.Tuple,ast.List)) and not any(isinstance(x,ast.Starred) for x in positional.elts):
                    assert len(re.findall(r"(?<!%)%[sbt]",query))==len(positional.elts),(m.__name__,node.lineno,"literal argument cardinality")
            elif node.func.attr=="invoke":
                assert "%" not in query,(m.__name__,node.lineno,"legacy invoke empty tuple literal percent")
    assert len(matched)>=25 and sql_count>=30
    assert 'c.execute(q) if args==() else c.execute(q,args)' in source
    print(json.dumps({"reviewer_glue_imports":len(modules),"bound_static_calls":len(matched),"literal_sql_calls_checked":sql_count,"sqlite_dialect_calls_checked":sqlite_count,"dynamic_call_shapes_not_executed":dynamic,"activation":False}),flush=True)
def catalog_probe(root,project,db,sql,dc,creds,profile,check):
    require_probe()
    source=generated_claim();Panel=actual_panel(source)
    info=json.loads(cmd("docker","inspect",db))[0]
    check("pg_driver_actual_network_none_no_ports",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"])
    mounts=[m for m in info["Mounts"] if m["Destination"]=="/var/run/postgresql" and m["Type"]=="volume" and m["Name"].startswith(project+"_")]
    assert len(mounts)==1;socketdir=Path(mounts[0]["Source"])
    assert socketdir.is_absolute() and (socketdir/".s.PGSQL.5432").is_socket()
    # Add only the disposable root process to the existing local installer
    # admin peer mapping; TCP remains disabled and no application permission
    # changes. Restore original map exactly in finally.
    ident=cmd("docker","exec","-u","postgres",db,"sh","-ec",'cat "$PGDATA/pg_ident.conf"')
    assert ident==b"prospective_schema postgres smarton_admin\n"
    def set_ident(data):
        cmd("docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/pg_ident.conf"',data=data)
        cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
    try:
        set_ident(ident+b"prospective_schema root smarton_admin\n")
        panel=Panel.__new__(Panel);panel.socketdir=socketdir;panel.local_actor="smarton_admin"
        import time
        for _ in range(40):
            try:
                with panel.admin_connect("smarton") as c:
                    assert c.execute("SELECT current_user,session_user,inet_client_addr() IS NULL,current_setting('server_version_num')::int/10000").fetchone()==("smarton_admin","smarton_admin",True,16)
                break
            except psycopg.OperationalError:time.sleep(.15)
        else:raise AssertionError("actual root peer not ready")
        check("pg_driver_actual_pg16_root_local_peer",True)
        # Reproduce only the harmless old query-driver incompatibility, no
        # execution side effect; exact new Panel method must pass.
        with panel.admin_connect("smarton") as c:
            try:c.execute("SELECT 'gm_%'::text",())
            except psycopg.ProgrammingError:pass
            else:raise AssertionError("expected old empty tuple driver refusal")
        check("pg_driver_original_empty_tuple_literal_percent_refused",True)
        check("pg_driver_exact_generated_panel_literal_percent",panel.admin("SELECT 'gm_%'::text")==[("gm_%",)])
        check("pg_driver_parameter_binding_preserved",panel.admin("SELECT %s::text, %s::integer",("gm_%",7))==[("gm_%",7)])
        before=snapshot(lambda a,q:panel.admin(q)[0][0],"smarton_admin")
        check("pg_driver_fixed_catalog_snapshot_matches_psql",before==snapshot(sql,"smarton_admin") and re.fullmatch(r"[a-f0-9]{64}",before) is not None)
        old_before=_old_catalog(panel)
        # Exact four accepted dormant SQL files, no activation helper.
        for path,digest in e2e.REVIEW_SQL.items():
            with panel.admin_connect("smarton") as c:
                assert c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True)
                c.commit();c.autocommit=True;c.execute(e2e.exact(path,digest),prepare=False)
        check("pg_driver_actual_four_dormant_sql_old_snapshot_unchanged",snapshot(lambda a,q:panel.admin(q)[0][0],"smarton_admin")==before)
        check("pg_driver_subsequent_shared_old_catalog_exact_unchanged",_old_catalog(panel)==old_before)
        check("pg_driver_scope_role_and_all_activity_absent",panel.admin("""SELECT NOT current115_metadata_review_scope_v1.session_enabled(),
          to_regrole('customer_strategy_metadata_review_service') IS NULL,
          (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
          (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
          (SELECT count(*) FROM snapshot_v1.production_dispatch),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")==[(True,True,0,0,0,0,0)])
        check("pg_driver_epoch_not_allocated",panel.admin("SELECT last_value,is_called FROM current115_metadata_admission_v1.enrollment_epoch_seq")==[(1,False)])
        # Actual parameterized role catalog SQL that is used by later ACL
        # preflight, on an existing dormant role only; no reviewer role.
        check("pg_driver_parameterized_dormant_acl_query",panel.admin("SELECT nspname FROM pg_namespace WHERE nspname=ANY(%s) AND has_schema_privilege(%s,oid,'USAGE') ORDER BY 1",(["current115_metadata_review_scope_v1"],"role_attempt_runtime"))==[])
    finally:
        set_ident(ident)
        assert cmd("docker","exec","-u","postgres",db,"sh","-ec",'cat "$PGDATA/pg_ident.conf"')==ident
        check("pg_driver_original_local_peer_mapping_restored",True)
if __name__=="__main__":
    require_probe()
    generated=generated_claim();actual_panel(generated);call_preflight(generated)
    main(catalog_probe)
