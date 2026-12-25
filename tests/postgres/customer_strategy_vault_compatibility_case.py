"""Combined prospective schema compatibility / explicit key gateway HOLD witness.

New fixture-only wrapper; reuses unchanged actual 52-stage schema rehearsal and
adds two independently pinned earlier product proposals in the required order.
Never changes real product authority, provider calls, keys or customer data.
"""
import ast,json,os
from hashlib import sha1,sha256
from pathlib import Path
from unittest.mock import patch
import psycopg
import customer_strategy_product_schema_case as schema
import customer_strategy_catalog_preflight_case as catalog

def main():
    if os.getenv("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes":
        raise AssertionError("disposable only")
    additional_roles=frozenset(("customer_offboard_approver","customer_offboard_runtime","customer_offboard_auditor"))
    normal=schema.source_inventory()
    def additional(name,pin):
        raw=(schema.ROOT/"internal/db"/name).read_bytes()
        if sha256(raw).hexdigest()!=pin:raise AssertionError("compatibility source drift")
        return (name,pin,"snapshot_owner",raw.decode())
    # 017 vault pin must be checked before GM/DeepSeek changes the write
    # function. Offboarding comes last; none of its actors are opened.
    sources=(additional("vault_enrollment_binding.proposal.sql","ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7"),)+normal+(
        additional("customer_offboard_v1.proposal.sql","cdcf4a67afb3e847a356f7f10e01a6df46cb90d61df3e38d5a9341481712b7f9"),)
    # Only test fixture source inventory/role list is parameterized here.
    # Actual SQL, migration authorities, role provisioning and DB runtime
    # functions execute unchanged; no DB/API/authorization mocks.
    with patch.object(schema,"source_inventory",lambda:sources),patch.object(schema,"STRATEGY_ROLES",schema.STRATEGY_ROLES|additional_roles):
        schema.main()
    catalog.main()
    checks=[]
    def check(name,value,want=True):
        if value!=want:raise AssertionError((name,value,want))
        checks.append(name)
    # Read the exact current gateway's source constants; do not call the
    # protected production startup or pass it fictitious credentials/TLS.
    raw=(schema.ROOT/"internal/runtime/customer_key_enrollment.py").read_bytes()
    check("gateway_exact_source_blob",sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"e8915a2528bdaaa2f44aa53ac2da2daeeae76f83")
    node=ast.parse(raw)
    values={n.targets[0].id:n.value for n in node.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
    pins=ast.literal_eval(values["PIN_SHA"])
    public=frozenset(ast.literal_eval(values["PUBLIC_NAMES"].args[0]))
    with psycopg.connect(**schema.ADDR,user=schema.ADMIN,dbname=schema.DB) as c:
        c.execute("SET LOCAL search_path=pg_catalog")
        got={n:(h,g) for n,h,g in c.execute("""SELECT p.proname,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
            has_function_privilege('vault_writer',p.oid,'EXECUTE')
            FROM pg_catalog.pg_proc p WHERE p.pronamespace IN ('snapshot_v1'::regnamespace,'profile_v1'::regnamespace)
             AND (p.proname='vault_admin_active' OR has_function_privilege('vault_writer',p.oid,'EXECUTE')) ORDER BY 1""").fetchall()}
        check("gateway_exact_two_extra_provider_grants",set(got)-set(pins),{"deepseek_admin_generation","deepseek_admin_write"})
        check("gateway_exact_grantee_inventory_mismatch",frozenset(n for n,(_,g) in got.items() if g),public|{"deepseek_admin_generation","deepseek_admin_write"})
        check("gateway_expected_017_write_pin",pins["vault_admin_write"],"45b12a9dbd804310e2a030d2b65e9605411ca4cf6a0b1a133f9eba755f686503")
        check("gateway_actual_union_write_pin",got["vault_admin_write"][0],"18998c29e628f7ad1bce94a185a1b53513e3f72395d0a78cd31e67ae2429bfc7")
        check("gateway_other_original_four_pins_unchanged",{n:got[n][0] for n in pins if n!="vault_admin_write"},{n:x for n,x in pins.items() if n!="vault_admin_write"})
        check("gateway_exact_helper_installed",got["vault_enrollment_binding"][0],"4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3")
        check("offboard_exact_function_installed",c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.offboard_approved_customer(bytea,text,text)')").fetchone(),("0fbee5278f54bf8132a7895c800b1f951e3e5a7f238760be0b372db9f9c43a0e",))
        check("no_vault_or_offboard_actor_connect",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT')",(sorted(additional_roles|{"vault_writer"}),)).fetchone(),(0,))
        check("combined_no_actual_provider_or_key",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.customer_api_vault),(SELECT count(*) FROM snapshot_v1.deepseek_vault)").fetchone(),(0,0,0))
    print(json.dumps({"passed":len(checks),"failed":0,"checks":checks,"gateway_compatibility":"HOLD_exact_current_policy_mismatch","real_gateway_startup":False,"provider_calls":0,"external_calls":0,"production":False},sort_keys=True))
if __name__=="__main__":main()
