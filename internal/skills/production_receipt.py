"""Independent provider usage reviewer, no invoice settlement or charge."""
from contextlib import closing
from .role_execution import ExecutionKey,Usage,_key_ok
from .openai_transport import ResponseEvidence
from .loader import _hex
from .deepseek_strategy_transport import DeepSeekResponseEvidence,MODEL,RATE

class ProductionUsageReviewer:
    def __init__(self,connections,key,verify_cost,*,expected_database,provider_mode="openai",provider_marker=False):
        if not callable(connections) or not callable(verify_cost) or not _key_ok(key) or type(expected_database) is not str:
            raise ValueError("receipt configuration")
        if provider_mode not in ("openai","deepseek"):raise ValueError("provider mode")
        # Opt-in only for a schema that has deepseek_full_context_v1.
        if type(provider_marker) is not bool:raise ValueError("provider marker")
        self._provider_marker=provider_marker
        self._provider_mode=provider_mode
        self._connections=connections;self._key=key;self._verify=verify_cost;self._database=expected_database
    def __call__(self,evidence):
        if type(evidence) is not (ResponseEvidence if self._provider_mode=="openai" else DeepSeekResponseEvidence) or not all(_hex(x) for x in
          (evidence.request_sha256,evidence.payload_sha256,evidence.configuration_sha256,evidence.response_id_sha256,evidence.response_sha256,evidence.reply_sha256)):
            return None
        try:
            if self._provider_mode=="deepseek" and (evidence.model!=MODEL or evidence.rate_version!=RATE or not _hex(evidence.tokenizer_sha256) or not _hex(evidence.pricing_sha256)):return None
            usage=self._verify(evidence)
            if type(usage) is not Usage or (usage.input_tokens,usage.output_tokens)!=(evidence.input_tokens,evidence.output_tokens):
                return None
            if self._provider_mode=="deepseek" and usage.cost_microusd!=evidence.upper_bound_microusd:return None
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return None
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                        nullif(current_setting('smarton.tenant',true),''),
                        NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                         AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if identity!=(self._database,"production_usage_reviewer","production_usage_reviewer",True,None,True,True):raise ValueError("connection")
                    if db.execute("SELECT set_config('smarton.tenant',%s,true)",(self._key.tenant,)).fetchone()!=(self._key.tenant,):raise ValueError("scope")
                    row=db.execute("""INSERT INTO snapshot_v1.production_usage_receipt
                       (tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd"""+(",provider" if self._provider_marker else "")+""")
                       VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s"""+(",%s" if self._provider_marker else "")+")",
                       (self._key.tenant,self._key.subject,self._key.job_id,evidence.request_sha256,evidence.payload_sha256,evidence.configuration_sha256,
                         evidence.response_id_sha256,evidence.response_sha256,evidence.reply_sha256,usage.input_tokens,usage.output_tokens,usage.cost_microusd)
                         +((self._provider_mode,) if self._provider_marker else ()))
                    if row.rowcount!=1:raise ValueError("receipt")
            return usage
        except Exception:return None

