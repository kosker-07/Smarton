"""Restricted DB adapter, review-only; no customer endpoint or provider activation."""
from contextlib import closing
from internal.connectors.play_store_performance import ApprovedReport,Receipt

ROLE="play_country_writer"
SIGS=("snapshot_v1.play_country_authority(text,text,text)","snapshot_v1.play_country_append(text,text,text,bigint,bigint,date,text,bigint,bigint,bytea,bytea,bytea,bytea,bytea)")

class PlayCountryRepository:
    def __init__(self,factory,expected_database):
        if not callable(factory) or type(expected_database) is not str:raise ValueError("Play repository")
        self._db=factory;self._name=expected_database
    def _query(self,sql,args):
        try:
            with closing(self._db()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":return None
                with db.transaction():
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'"); db.execute("SET LOCAL statement_timeout='5s'")
                    role=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                        rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                        NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if role!=(self._name,ROLE,ROLE,True,True,True):return None
                    acl=db.execute("""SELECT
                     (SELECT count(*)=2 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(SIGS),list(SIGS))).fetchone()
                    if acl!=(True,True,True):return None
                    return db.execute(sql,args).fetchone()
        except Exception:return None
    def current(self,t,s,a):
        row=self._query("""SELECT tenant_id,subject,account,generation,bucket,package,country,day,credential_ref,expires_at,adult_sha,app_access_sha,approval_sha FROM snapshot_v1.play_country_authority(%s,%s,%s)""",(t,s,a))
        if row is None:return None
        try:
            if tuple(row[:3])!=(t,s,a):return None
            approval=ApprovedReport(*row[:7],row[7].isoformat(),*row[8:12])
            if approval.fingerprint!=row[12]:return None
            return approval
        except Exception:return None
    def append_if_current(self,a,r):
        if type(a) is not ApprovedReport or type(r) is not Receipt or a.fingerprint!=r.approval_sha or (a.generation,a.day,a.country)!=(r.generation,r.day,r.country):return None
        row=self._query("""SELECT snapshot_v1.play_country_append(%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s,%s)""",(a.tenant,a.subject,a.account,r.generation,r.observed_at,r.day,r.country,r.acquisitions,r.visitors,r.approval_sha,r.request_sha,r.response_sha,r.payload_sha,r.receipt_sha))
        return row[0] if row and row[0]==r.receipt_sha else None
