"""Same-signed scratch A01 protected mTLS broker, one local synthetic TLS only."""
from hashlib import sha256
from base64 import b64encode,b64decode
import json,sys,time,subprocess
from pathlib import Path
from psycopg import sql
from internal.runtime.provider_openai_loopback_review_wire import redacted_correlation
from internal.runtime.provider_openai_broker_positive_packet_review import fixture_bundle
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.skills.openai_transport import DispatchPermit,_payload
from openai_managed_a01_positive_broker_case import SIGS,_response
import openai_lost_reply_wire_case as fixturewire
ROOT=Path(__file__).resolve().parents[2]
def h(b):return sha256(b).hexdigest()
def run(panel,a,request,execution,w,contract,content,policy,enrollment,connect,check):
    k=a.key;t,s,j=k.tenant,k.subject,k.job_id
    br="customer_strategy_transport_broker";runtime="role_attempt_runtime"
    payload=execution["provider"]["payload_sha256"];plan_sha=w["execution_plan_sha"]
    with panel.pg.admin_connect("smarton") as c:
        check("wire_review_prereqs_before_scratch_grants",c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,True))
        check("wire_all_canonical_callbacks_initially_private",c.execute("SELECT bool_and(NOT has_function_privilege(%s,v,'EXECUTE')) FROM unnest(%s::text[]) v",(runtime,list(SIGS))).fetchone(),(True,))
        launch_sha=c.execute("SELECT encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex') FROM snapshot_v1.manifest_launch_approval x WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,j)).fetchone()[0]
        settings=("log_parameter_max_length","log_parameter_max_length_on_error")
        before={role:dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or [])) for role in (br,runtime)}
        for role in before:
            for setting in settings:c.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(role),sql.Identifier(setting)))
        for sig in SIGS:c.execute(sql.SQL("GRANT EXECUTE ON FUNCTION "+sig+" TO {}").format(sql.Identifier(runtime)))
        c.commit()
    try:
        # Read-only pinpoint of the preserved preflight fingerprints. Public
        # SQL body digests and role/ACL booleans only, no bindings or secrets.
        from internal.runtime import provider_openai_broker_positive_review as legacy
        from internal.runtime.provider_openai_broker_signed_mtls_review import RESPONSE_PREREQ_PIN
        with connect(panel,runtime) as c:
            with c.transaction():
                legacy.setup_tx(c)
                identity=c.execute(legacy._IDENTITY_SQL).fetchone()
                wanted=("smarton",runtime,runtime,"read committed","off",True,None,None,True,True,True,True,True,"0","0")
                print("SIGNED_BROKER_IDENTITY_FIELD_MATCHES",tuple(x==y for x,y in zip(identity,wanted)),flush=True)
                check("wire_all_current_canonical_role_fields_exact",identity,wanted)
                pins=[(legacy.CONSUME,legacy.CONSUME_DIGEST,True,"v",True),(legacy.WITNESS,legacy.WITNESS_DIGEST,True,"v",True),
                      (legacy.ARM,legacy.ARM_DIGEST,True,"v",True),(legacy.OBSERVE,legacy.OBSERVE_DIGEST,True,"v",True),
                      ("snapshot_v1.managed_a01_response_prereqs()",RESPONSE_PREREQ_PIN,False,"s",False),
                      *[(sig,digest,True,"v",True) for sig,digest in legacy.WIRE_PINS],
                      ("snapshot_v1.broker_wire_prereqs()","79fd68ab8c2189a030084c5ab84ed81e565ef6c299faeeded23e03ca48759b2d",False,"s",False),
                      ("snapshot_v1.broker_wire_catalog_fingerprint()","fa1beebf4eb781a7741a9bda6bc300ba4c82bb0910124b069a2d6aae3867f145",False,"s",False)]
                for sig,digest,definer,vol,grant in pins:
                    current=c.execute(legacy._PIN_SQL,(grant,sig)).fetchone()
                    want=(digest,definer,vol,"snapshot_owner",True,grant,True)
                    print("SIGNED_BROKER_PIN",sig,dict(exact=current==want,body_sha=current[0] if current else None,other_fields_match=current[1:]==want[1:] if current else False),flush=True)
                    check("wire_current_pin_"+sig,current,want)
        expires=min(int(time.time())+40,a.lease_until-1)
        check("wire_original_lease_sufficient",expires>time.time()+8)
        with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true),set_config('smarton.broker_job',%s,true)",(t,s,j))
            c.execute("INSERT INTO snapshot_v1.manifest_broker_send_enable VALUES(%s,%s,%s,'A01',1,%s,to_timestamp(%s))",(t,s,j,launch_sha,expires));c.commit()
        raw=_response(a);body=_payload(request);correlation=redacted_correlation(request.request_sha256)
        print("SIGNED_A01_PHASE_before_broker_seconds_remaining",a.lease_until-int(time.time()),flush=True)
        check("wire_exact_original_approved_payload",h(body),payload)
        old_key=fixturewire._TEST_KEY;fixturewire._TEST_KEY="sk-synthetic-never-sent-a01"
        try:
            with fixturewire.fake_provider(correlation,response="complete",reply_bytes=raw) as (wire,observed):
                def invoke(expected):
                    packet={"fixture":"disposable-signed-a01-mtls-broker-review","host":"127.0.0.1","port":5432,"database":"smarton",
                        "logins":{role:{"password":panel.passwords[role],"cert":(panel.pem/(role+".crt")).read_text(),"key":(panel.pem/(role+".key")).read_text()} for role in (br,runtime)},
                        "enrollment_b64":b64encode(enrollment).decode("ascii"),"ca":(panel.pem/"ca.pem").read_text(),
                        "tenant":t,"subject":s,"job":j,"worker_actor":k.worker_actor,"generation":1,"launch_sha":launch_sha,"epoch":1,
                        "request_sha":request.request_sha256,"payload_sha":payload,"shape_sha":exact_request_shape_sha256(request),"plan_sha":plan_sha,
                        "expires":min(int(time.time())+90,a.lease_until),
                        "wire":{"port":wire.port,"certificate_b64":b64encode(wire.certificate_pem).decode("ascii"),"certificate_sha":wire.certificate_sha256,"payload_b64":b64encode(body).decode("ascii"),"correlation":correlation},
                        "bundle":fixture_bundle(a,request,contract,content)}
                    proc=subprocess.run(["sudo","-n",sys.executable,str(ROOT/"tests/postgres/signed_a01_mtls_broker_process_fixture.py")],input=json.dumps(packet),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
                    check("wire_supervisor_no_credentials_"+str(expected),all(secret not in proc.stdout+proc.stderr for secret in (panel.passwords[br],panel.passwords[runtime],packet["enrollment_b64"],"sk-synthetic-never-sent-a01")))
                    try:value=json.loads(proc.stdout)
                    except json.JSONDecodeError:raise AssertionError("wire supervisor invalid redacted status") from None
                    private=value.pop("protected_response",None)
                    diag=value.pop("redacted_diagnostic",None)
                    if (proc.returncode,value)!=(0,{"positive_observed":expected,"broker_exit":78,"private_dsns_denied":True,"ip_denied":True,"no_ipc_payload":True}):
                        raise AssertionError("wire protected broker expected="+str(expected)+" diag="+str(diag)+" stage="+str(value.get("fixture_setup_failure"))+" line="+str(value.get("line"))+" child_status="+repr({k:value.get(k) for k in ("broker_exit","worker_exit","worker_timeout_hint","worker_empty")}))
                    check("wire_actual_nonroot_protected_broker_"+str(expected),True)
                    check("wire_protected_handoff_present_"+str(expected),type(private) is dict,expected)
                    return private
                tick=time.monotonic();received=invoke(True)
                print("SIGNED_A01_PHASE_broker",round(time.monotonic()-tick,3),"remaining",a.lease_until-int(time.time()),flush=True)
                check("wire_exact_single_actual_TLS_POST",observed,[{"path":"/v1/responses","body_sha":payload,"exact_length":True,"credential_ok":True,"correlation":correlation,"tls":True}])
                check("wire_exactly_one_protected_invocation",len(observed),1)
        finally:fixturewire._TEST_KEY=old_key
        check("wire_exact_private_packet_shape",set(received),{"kind","raw","permit","request_sha256","response_sha256","normalized_sha256"})
        check("wire_exact_protected_response",h(b64decode(received["raw"],validate=True)),h(raw))
        check("wire_exact_observed_request",received["request_sha256"],request.request_sha256)
        permit=DispatchPermit(request.request_sha256,payload,a.model,*received["permit"])
        response=review_managed_a01_response(request,policy,permit,b64decode(received["raw"],validate=True))
        check("wire_exact_private_observation_digests",panel.admin("SELECT request_sha,payload_sha,response_sha,normalized_output_sha FROM snapshot_v1.manifest_broker_response_observed WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,j)),[(request.request_sha256,payload,response.evidence.response_sha256,response.normalized_sha256)])
        check("wire_one_dispatch_admission_observation_no_usage",panel.admin("""SELECT
          (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_response_observed),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_unknown)"""),[(1,1,1,0,0)])
        with connect(panel,runtime) as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,k.worker_actor))
            inputs=(t,s,j,k.worker_actor,1,request.request_sha256,payload,a.model)
            check("wire_postcommit_direct_consume_denied",c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",inputs).fetchall(),[])
            check("wire_postcommit_direct_reverify_denied",c.execute("SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",inputs).fetchall(),[])
            check("wire_postcommit_ciphertext_denied",c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",inputs[:5]+(w["credential_ref"],w["config_sha"])).fetchone(),(0,))
    finally:
        with panel.pg.admin_connect("smarton") as c:
            for sig in SIGS:c.execute(sql.SQL("REVOKE EXECUTE ON FUNCTION "+sig+" FROM {}").format(sql.Identifier(runtime)))
            for role,config in before.items():
                for setting in settings:
                    if setting in config:c.execute(sql.SQL("ALTER ROLE {} SET {} TO {}").format(sql.Identifier(role),sql.Identifier(setting),sql.Literal(config[setting])))
                    else:c.execute(sql.SQL("ALTER ROLE {} RESET {}").format(sql.Identifier(role),sql.Identifier(setting)))
            c.commit()
            check("wire_private_callback_grants_restored",c.execute("SELECT bool_and(NOT has_function_privilege(%s,v,'EXECUTE')) FROM unnest(%s::text[]) v",(runtime,list(SIGS))).fetchone(),(True,))
            check("wire_prereqs_after_grants_retired",c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,True))

    return b64decode(received["raw"],validate=True),permit,response
