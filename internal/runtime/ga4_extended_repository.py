"""Trusted server adapter. No public selector or synthetic transport persistence."""
from contextlib import closing
from internal.connectors.ga4_extended import AdultReportGrant,ReportClient,Report,CATALOG,authority_ok
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
from internal.connectors.ga4_live import _proof_ok
from internal.contracts.service import Context

class ExtendedReports:
    def __init__(self,factory,*,expected_database,current_scope,client,setup_verifier,strict_definition=False):
        if not callable(factory) or not callable(current_scope) or type(client) is not ReportClient or type(setup_verifier) is not GA4AdminStreamVerifier:raise ValueError('report setup')
        if type(strict_definition) is not bool:raise ValueError('report setup')
        self._strict_definition=strict_definition
        self._setup=setup_verifier
        self._db=factory;self._database=expected_database;self._scope=current_scope;self._client=client
    def _query(self,sql,args):
        try:
            with closing(self._db()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return None
                with db.transaction():
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    role=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                        rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                        NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if role!=(self._database,'ga4_report_writer','ga4_report_writer',True,True,True):return None
                    sigs=['snapshot_v1.ga4_ext_authority(text,text,text,text)','snapshot_v1.ga4_ext_append_proven(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea,bytea,bigint,bytea,bytea,bigint)']
                    acl=db.execute("""SELECT
                        (SELECT count(*)=2 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                        NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                        NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(sigs,sigs)).fetchone()
                    if acl!=(True,True,True):return None
                    if self._strict_definition:
                        pins=("152c22cf4a60494a02cdbe0c6fe064467c30c0252678807a2eb4aadaccf8d916",
                              "398a21bfe7cfa1a39723a5e5a03a9d8ed0d0315cee0abadea0a7f514c3c015af")
                        for sig,pin in zip(sigs,pins):
                            exact=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s
                                AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                                    WHERE a.privilege_type='EXECUTE' AND
                                      (a.grantee NOT IN (p.proowner,(SELECT oid FROM pg_roles WHERE rolname='ga4_report_writer'))
                                       OR (a.grantee<>p.proowner AND a.is_grantable)))
                                FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(pin,sig)).fetchone()
                            if exact!=(True,):return None
                    return db.execute(sql,args).fetchone()
        except Exception:return None
    def _authority(self,context,binding,kind):
        b=binding.inventory
        r=self._query('SELECT * FROM snapshot_v1.ga4_ext_authority(%s,%s,%s,%s)',(context.tenant,context.subject,b.account,kind))
        if not r:return None
        g,bg,bh,ag,att,ex=r
        return AdultReportGrant(context.tenant,context.subject,b.account,g,bg,bh,kind,ag,att,ex)
    def collect(self,context,kind):
        # Trusted context and fixed report kind only. No external fixture can
        # be persisted or presented as a production observation.
        if type(context) is not Context or context.mfa is not True or kind not in CATALOG or not self._client.enabled or not self._client.actual_transport or not self._setup.enabled or not self._setup.actual_transport:return None
        try:
            binding,base=self._scope(context)
            extended=self._authority(context,binding,kind)
            def current():
                now_binding,now_base=self._scope(context)
                if (now_binding,now_base)!=(binding,base):return None
                return self._authority(context,binding,kind)
            # Google names exactly this app stream first, under the same binding, grant and credential; else no report is asked for.
            if extended is None:return None
            proof=self._setup.verify(context,binding,base)
            if not _proof_ok(proof,binding,base) or current()!=extended:return None
            report=self._client.read(context,binding,base,extended,kind,current)
            if not _proof_ok(proof,binding,base,report.observed) or current()!=extended:return None
            row=self._query('SELECT snapshot_v1.ga4_ext_append_proven(%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (context.tenant,context.subject,binding.inventory.account,kind,extended.approval_generation,report.observed,report.end,list(report.request_sha),list(report.response_sha),report.payload,report.payload_sha,proof.credential_sha256,proof.credential_generation,proof.request_sha256,proof.response_sha256,proof.observed_at))
            if row is None or type(row[0]) is not bytes or len(row[0])!=32 or current()!=extended:return None
            return row[0].hex()
        except Exception:return None
