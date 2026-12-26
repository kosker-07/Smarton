"""Read-only stage profile inventory on immutable actual corrected115 stopped catalog.

No grant, execution, repin, source row, credential or provider lookup. Report
only installed function signatures/body digests and public ACL metadata. The
inventory is evidence, never a runtime authority or automatically trusted pin.
"""
import json,os
from internal.runtime import managed_openai_four_late_v9_a14_claim_worker_rpc as worker
from internal.runtime import provider_openai_broker_positive_review as a01
from internal.runtime import provider_openai_a02_stage_positive_review as a02
from internal.runtime import provider_openai_a13_stage_positive_review as a13
from internal.runtime import provider_openai_a14_stage_positive_review as a14
from internal.runtime import provider_openai_a14_composed_receipt_reviewer_process as receipt

def inspect(sql,admin,check,profile):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_FOUR_STAGE_115_PIN_PROBE_ONLY")=="yes"
    def literal(v):return "'"+v.replace("'","''")+"'"
    def names(items):return ",".join(literal(v) for v in sorted(set(items)))
    specs={}
    for stage in ("A01","A02","A13","A14"):
        specs["old_worker_"+stage]=[(s,h,d,w,g,"role_attempt_runtime") for s,h,d,w,g in worker.pin_specs(stage)]
    signed_metadata="f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7"
    signed_response="0c07cf9aa5e217253769a8948ea3995f6d681cb798bf163b06b17720c559d70c"
    specs["old_A01_signed_metadata"]=[(s,signed_metadata if s=="snapshot_v1.broker_metadata_prerequisites()" else h,d,w,g,a01.ROLE) for s,h,d,w,g in a01._PINS]
    specs["old_A01_signed_canonical"]=[(s,h,True,"v",True,a01.CANONICAL_ROLE) for s,h in ((a01.CONSUME,a01.CONSUME_DIGEST),(a01.WITNESS,a01.WITNESS_DIGEST),(a01.ARM,a01.ARM_DIGEST),(a01.OBSERVE,a01.OBSERVE_DIGEST),*a01.WIRE_PINS)]+[
       ("snapshot_v1.managed_a01_response_prereqs()",signed_response,False,"s",False,a01.CANONICAL_ROLE),
       ("snapshot_v1.broker_wire_prereqs()","79fd68ab8c2189a030084c5ab84ed81e565ef6c299faeeded23e03ca48759b2d",False,"s",False,a01.CANONICAL_ROLE),
       ("snapshot_v1.broker_wire_catalog_fingerprint()","fa1beebf4eb781a7741a9bda6bc300ba4c82bb0910124b069a2d6aae3867f145",False,"s",False,a01.CANONICAL_ROLE)]
    for role,module in (("A02",a02),("A13",a13),("A14",a14)):
        specs["old_"+role+"_canonical"]=[(s,h,d,w,g,module.CANONICAL_ROLE) for s,h,d,w,g in module.PINS]
        specs["old_"+role+"_metadata"]=[(s,module.META_PIN if s==module.PREREQ else h,d,w,g,module.ROLE) for s,h,d,w,g in module.META_PINS]
    specs["old_four_receipt_reviewer"]=[(s,h,d,w,g,receipt.ROLE) for s,h,d,w,g in receipt.PINS]
    signatures={x[0] for rows in specs.values() for x in rows}
    signatures.update(profile.WIRE_PRIVATE)
    for sig in ("snapshot_v1.role_attempt_audit_event(text,text,text,text,bigint,text,text,text,text,text,text,text)",
      "snapshot_v1.attempt_current_row(text,text,text,text,bigint)",
      "snapshot_v1.manifest_transport_catalog()","snapshot_v1.manifest_launch_prerequisites()","snapshot_v1.broker_metadata_prerequisites()"):
        signatures.add(sig)
    query="""SELECT coalesce(json_object_agg(v.sig,json_build_object('sha',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
      'owner',pg_get_userbyid(p.proowner),'definer',p.prosecdef,'vol',p.provolatile::text,
      'fixed_search_path',p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
      'execute_roles',(SELECT coalesce(json_agg(CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END ORDER BY a.grantee),'[]') FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.privilege_type='EXECUTE'),
      'grantable_other',EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND a.is_grantable))),'{}')::text
      FROM (SELECT unnest(ARRAY["""+names(signatures)+"""]) sig) v JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)"""
    actual=json.loads(sql(admin,query))
    check("four_stage_probe_catalog_present",all(s in actual for s in signatures if s!="snapshot_v1.audit_role_attempt(text,text,text,text,bigint,text,text,text,text,text,text)"))
    check("four_stage_probe_owner_exact",all(v["owner"]=="snapshot_owner" and not v["grantable_other"] and "PUBLIC" not in v["execute_roles"] for v in actual.values()))
    result={}
    for name,rows in specs.items():
        compared=[]
        for sig,h,d,w,g,role in rows:
            v=actual.get(sig)
            expected_roles=["snapshot_owner",role] if g else ["snapshot_owner"]
            okay=bool(v and (h is None or h==v["sha"]) and v["definer"]==d and v["vol"]==w and v["fixed_search_path"] and set(v["execute_roles"])==set(expected_roles))
            compared.append(dict(signature=sig,expected_sha=h,expected_execute=role if g else "owner-only",exact=okay,actual=v))
        result[name]=compared
    for stage in ("A01","A02","A13","A14"):
        check("four_stage_probe_old_worker_HOLD_"+stage,any(not v["exact"] for v in result["old_worker_"+stage]))
    for stage in ("A02","A13","A14"):
        check("four_stage_probe_old_broker_HOLD_"+stage,any(not v["exact"] for n in ("old_"+stage+"_canonical","old_"+stage+"_metadata") for v in result[n]))
    check("four_stage_probe_old_A01_signed_HOLD",any(not v["exact"] for n in ("old_A01_signed_canonical","old_A01_signed_metadata") for v in result[n]))
    check("four_stage_probe_ungranted_receipt_HOLD",any(not v["exact"] for v in result["old_four_receipt_reviewer"]))
    own_only=all(actual[s]["execute_roles"]==["snapshot_owner"] for s in profile.WIRE_PRIVATE)
    check("four_stage_probe_wire_callbacks_owner_only",own_only)
    gm=json.loads(sql(admin,"""SELECT coalesce(json_agg(json_build_object('signature',p.oid::regprocedure::text,'body_sha',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),'owner',pg_get_userbyid(p.proowner),
      'owner_only',NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) ORDER BY p.oid::regprocedure::text),'[]')::text
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ("""+names(profile.prior.GM_SCHEMAS)+")"))
    check("four_stage_probe_GM_callbacks_owner_only",len(gm)>0 and all(v["owner"]=="snapshot_owner" and v["owner_only"] for v in gm))
    check("four_stage_probe_GM_stops_retained",sql(admin,"SELECT count(*)=3 FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped') AND tgenabled='O' AND NOT tgisinternal")=="t")
    check("four_stage_probe_no_role_activation_or_provider_rows",sql(admin,"SELECT (SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)=19 AND (SELECT count(*) FROM snapshot_v1.role_attempt)=0 AND (SELECT count(*) FROM snapshot_v1.production_dispatch)=0 AND (SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0")=="t")
    print(json.dumps(dict(current115_four_stage_pin_inventory=True,old_profiles_HOLD=True,actual_parent=False,activation=False,external=0,production=False,comparisons=result,gm_private_callbacks=gm),separators=(",",":")),flush=True)
