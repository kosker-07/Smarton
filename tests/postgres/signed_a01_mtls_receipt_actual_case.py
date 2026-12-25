"""Actual separate signed scratch reviewer custody; no provider, no publication."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import base64,json,subprocess,sys,time
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from psycopg import sql
from internal.runtime.provider_broker_process_proposal import _wire
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.runtime.provider_openai_a01_signed_mtls_receipt_reviewer import ROLE,PURPOSE
from internal.runtime.provider_openai_a01_receipt_reviewer_process import CONFIRM
ROOT=Path(__file__).resolve().parents[2]
UID=61241

def run(panel,a,req,policy,permit,raw,response,check):
    exact=review_managed_a01_response(req,policy,permit,raw)
    check("signed_receipt_parent_raw_exact_match",exact,response)
    fields={k:getattr(permit,k) for k in ("configuration_sha256","deadline","approved_input_tokens","input_rate_microusd_per_million","output_rate_microusd_per_million","owner_cap_microusd")}
    plan={"purpose":PURPOSE,"database":"smarton","expires_at":min(int(time.time())+40,permit.deadline-1),
        "authority":asdict(a),"authority_sha":sha256(_wire(asdict(a))).hexdigest(),"request_sha":req.request_sha256,
        "payload_sha":permit.payload_sha256,"response_sha":sha256(raw).hexdigest(),"normalized_sha":exact.normalized_sha256,"reviewer_cert_sha":sha256(x509.load_pem_x509_certificate((panel.pem/(ROLE+".crt")).read_bytes()).public_bytes(Encoding.DER)).hexdigest(),"permit":fields,
        "evidence":[{"id":ev.artifact_id,"sha256":ev.sha256,"content_b64":base64.b64encode(ev.content).decode()} for ev in req.evidence]}
    check("signed_receipt_original_lease_sufficient",plan["expires_at"]>time.time()+8)
    data=_wire({"fixture":"disposable-signed-a01-independent-mtls-reviewer","reviewer_password":panel.passwords[ROLE],"ca":(panel.pem/"ca.pem").read_text(),
        "cert":(panel.pem/(ROLE+".crt")).read_text(),"key":(panel.pem/(ROLE+".key")).read_text(),"plan":plan,"raw_b64":base64.b64encode(raw).decode()})
    check("signed_receipt_no_broker_worker_vault_authority",all(v not in data for v in
        (panel.passwords["role_attempt_runtime"].encode(),panel.passwords["customer_strategy_transport_broker"].encode(),b"sk-synthetic-never-sent-a01",permit.credential_ref.encode(),b"smarton-vault-key")))
    settings=("log_parameter_max_length","log_parameter_max_length_on_error")
    with panel.pg.admin_connect("smarton") as c:
        check("signed_receipt_confirmation_initial_private",c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE')",(ROLE,CONFIRM)).fetchone(),(True,))
        old=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(ROLE,)).fetchone()[0] or []))
        for setting in settings:c.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(ROLE),sql.Identifier(setting)))
        c.execute(sql.SQL("GRANT EXECUTE ON FUNCTION "+CONFIRM+" TO {}").format(sql.Identifier(ROLE)));c.commit()
    try:
        result=subprocess.run(["sudo","-n","env","GITHUB_ACTIONS=true","SMARTON_SIGNED_A01_REVIEWER_PROCESS_DISPOSABLE_ONLY=yes",sys.executable,
            str(ROOT/"tests/postgres/signed_a01_mtls_receipt_reviewer_process_fixture.py")],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
        check("signed_receipt_supervisor_no_stderr",(result.returncode,result.stderr),(0,b""))
        replies=json.loads(result.stdout)
        check("signed_receipt_one_actual_case",[x["kind"] for x in replies],["positive"])
        check("signed_receipt_all_private_paths_denied",[x["private_paths_denied"] for x in replies],[True])
        pos=replies[0];e=exact.evidence
        if pos["code"]!=0:
            v=pos.get("result",{})
            stage=v.get("stage");error=v.get("error")
            print("SIGNED_RECEIPT_HOLD_STAGE",stage if stage in ("identity","review","mount","acl","confirm","receipt") else "unknown",
                  error if error in ("Blocked","StartupBlocked","QueryCanceled","OperationalError","InsufficientPrivilege","ValueError","AssertionError") else "other",flush=True)
        check("signed_receipt_actual_independent_nonroot_commit",(pos["code"],pos["result"]),(0,{"status":"RECEIPT_COMMITTED","pid":pos["actual_pid"],"uid":UID,
            "request_sha":e.request_sha256,"payload_sha":e.payload_sha256,"response_sha":e.response_sha256,"reply_sha":e.reply_sha256,
            "normalized_sha":exact.normalized_sha256,"usage":asdict(exact.usage),"exact_acl":True,"protected_mount":True,"native_mtls":True}))
        check("signed_receipt_no_raw_or_credential_output",raw not in result.stdout and panel.passwords[ROLE].encode() not in result.stdout and b"sk-synthetic-never-sent-a01" not in result.stdout)
        j=a.key.job_id
        check("signed_receipt_exact_independent_confirmation",panel.admin("SELECT normalized_output_sha,response_sha,reviewer_login FROM snapshot_v1.manifest_broker_response_reviewed WHERE job_id=%s",(j,)),[(exact.normalized_sha256,e.response_sha256,ROLE)])
        check("signed_receipt_exact_usage",panel.admin("""SELECT request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider
             FROM snapshot_v1.production_usage_receipt WHERE job_id=%s""",(j,)),[(e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,
            exact.usage.input_tokens,exact.usage.output_tokens,exact.usage.cost_microusd,"openai")])
        check("signed_receipt_one_confirmation_one_usage",panel.admin("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_response_reviewed WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(j,j)),[(1,1)])
        return exact
    finally:
        with panel.pg.admin_connect("smarton") as c:
            c.execute(sql.SQL("REVOKE EXECUTE ON FUNCTION "+CONFIRM+" FROM {}").format(sql.Identifier(ROLE)))
            for setting in settings:
                if setting in old:c.execute(sql.SQL("ALTER ROLE {} SET {} TO {}").format(sql.Identifier(ROLE),sql.Identifier(setting),sql.Literal(old[setting])))
                else:c.execute(sql.SQL("ALTER ROLE {} RESET {}").format(sql.Identifier(ROLE),sql.Identifier(setting)))
            c.commit()
            check("signed_receipt_confirmation_grant_restored",c.execute("SELECT NOT has_function_privilege(%s,%s,'EXECUTE')",(ROLE,CONFIRM)).fetchone(),(True,))
