#!/usr/bin/env python3
"""Fresh, separate GA4 product DB overlay. Local peer schema phase only.

No tenant, consent, credentials for Google or provider execution are created.
The six DB login passwords come from a private ephemeral operator stdin
and never enter the reviewed source, a log, or the ordinary app secrets.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from deploy.smarton.customer_db_business_operator import need,unique,history,scram_matches
from deploy.smarton.customer_db_vault_operator import scope

UID=1184
BASE='ga4_observation_writer'
ROLES=frozenset((BASE,'ga4_core_preflight_reader','ga4_core_consent_reviewer','ga4_core_consent_operator','ga4_core_execution_source','ga4_core_execution_audit'))
PINS=(
 ('ga4_core_collector_preflight_v1','82eb785a7d639154f416b6d1f54c3313889ba022042db1e789d8986d78a030e5'),
 ('ga4_core_consent_operator_v1','e1397ed7abf181b666ec6c1177d7c5cf7aa552e2a54ec2a5583389133a03a49e'),
 ('ga4_core_execution_v1','3598f5d2da7943981e8e65253ae7e1392f06c86ae27d4dafd87c61129b19bb4e'))
GUARD='5ee1d132f80c90fde7785c004a7bc0fe74115007428ea86a2cce70f695a050d8'
HEX=re.compile(r'[0-9a-f]{64}',re.ASCII)

def parse(raw):
    need(0<len(raw)<=4096,'input-size')
    v=json.loads(raw,object_pairs_hook=unique)
    need(type(v) is dict and set(v)=={'version','clusterNonce','passwords'}
      and type(v['version']) is int and v['version']==1
      and type(v['clusterNonce']) is str and HEX.fullmatch(v['clusterNonce']) is not None
      and type(v['passwords']) is dict and set(v['passwords'])==ROLES,'input-shape')
    values=v['passwords']
    need(all(type(x) is str and HEX.fullmatch(x) is not None for x in values.values())
         and len(set(values.values()))==6 and v['clusterNonce'] not in values.values(),'independent-secrets')
    return sha256(bytes.fromhex(v['clusterNonce'])).hexdigest(),values

def sources():
    out=[]
    for file,pin in PINS:
        raw=(ROOT/'internal/db'/f'{file}.proposal.sql').read_bytes()
        need(sha256(raw).hexdigest()==pin,'ga4-source-pin')
        text=raw.decode('utf-8')
        need(text.count('\nBEGIN;\n')==1 and text.endswith('\nCOMMIT;\n'),'proposal-wrapper')
        out.append(text.replace('\nBEGIN;\n','\n',1).removesuffix('\nCOMMIT;\n'))
    raw=(ROOT/'deploy/smarton/customer_ga4_core_runtime_guard.sql').read_bytes()
    need(sha256(raw).hexdigest()==GUARD,'ga4-catalog-guard-pin')
    return out,raw.decode('utf-8')

def verify_phase(conn):
    path=conn.execute("SELECT current_setting('data_directory'),current_setting('hba_file'),current_setting('ident_file')").fetchone()
    need(path==('/var/lib/postgresql/data/pgdata','/run/smarton-customer-business-mtls/pg_hba.conf','/run/smarton-customer-business-mtls/pg_ident.conf'),'ga4-product-path')
    hba=conn.execute("""SELECT type,database,user_name,address,auth_method,options,error
       FROM pg_catalog.pg_hba_file_rules ORDER BY line_number""").fetchall()
    need(len(hba)==6 and hba[0]==('local',['smarton'],['smarton_admin'],None,'peer',['map=customer_ga4_schema'],None)
         and all(r[4]=='reject' and r[6] is None for r in hba[1:]),'ga4-local-schema-phase')
    maps=conn.execute("SELECT map_name,sys_name,pg_username,error FROM pg_ident_file_mappings ORDER BY line_number").fetchall()
    need(maps==[('customer_ga4_schema','smarton_ga4_admin','smarton_admin',None)],'ga4-peer-map')

def role_inventory(conn):
    return conn.execute("""SELECT rolname,rolpassword,rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
         AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
         has_database_privilege(r.oid,'smarton','CONNECT') FROM pg_authid r
         WHERE rolname=ANY(%s) ORDER BY rolname""",(sorted(ROLES),)).fetchall()

def install(conn,digest,passwords):
    from psycopg import sql
    texts,guard=sources()
    need(conn.autocommit is False and conn.info.transaction_status.name=='IDLE','idle-connection')
    with conn.transaction():
        scope(conn,'smarton_admin',digest)
        verify_phase(conn)
        prior=history(conn)
        need(conn.execute('SELECT count(*)=5 FROM smarton_customer_boundary.business_review_ledger').fetchone()==(True,)
          and conn.execute('SELECT count(*)=1 FROM smarton_customer_boundary.vault_access_review_ledger').fetchone()==(True,),'previous-reviewed-phases')
        existing=conn.execute("SELECT to_regclass('smarton_customer_boundary.ga4_core_review_ledger') IS NOT NULL").fetchone()==(True,)
        rows=role_inventory(conn)
        if existing:
            need(len(rows)==6 and all(unpriv and allow and scram_matches(verifier,passwords[role]) for role,verifier,unpriv,allow in rows),'ga4-role-drift')
            need(conn.execute(guard).fetchone()==(True,),'ga4-catalog-drift')
            return {'applied':False,'networkRoles':6,'proposals':3,'canonicalPromotion':False,'actualGoogle':False}
        need(rows==[(BASE,None,True,False)],'ga4-role-not-fresh')
        need(conn.execute("""SELECT to_regnamespace('ga4_core_ssl_meta') IS NULL
            AND NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname='sslinfo')
            AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='snapshot_v1' AND left(c.relname,9)='ga4_core_')""").fetchone()==(True,),'ga4-schema-not-fresh')
        verifiers=conn.execute('SELECT rolpassword FROM pg_authid WHERE rolpassword IS NOT NULL').fetchall()
        need(all(not scram_matches(v,p) for (v,) in verifiers for p in passwords.values()),'reused-existing-password')
        for role in sorted(ROLES):
            if role!=BASE:
                conn.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL').format(sql.Identifier(role)))
        conn.execute("""CREATE TABLE smarton_customer_boundary.ga4_core_review_ledger(
            sequence integer PRIMARY KEY CHECK(sequence BETWEEN 1 AND 3),source_sha256 text NOT NULL UNIQUE CHECK(source_sha256~'^[0-9a-f]{64}$'))""")
        conn.execute('REVOKE ALL ON smarton_customer_boundary.ga4_core_review_ledger FROM PUBLIC')
        for i,(text,(_,pin)) in enumerate(zip(texts,PINS),1):
            conn.execute(text,prepare=False)
            conn.execute('RESET ROLE')
            conn.execute('SET LOCAL search_path=pg_catalog,pg_temp')
            need(history(conn)==prior,'ga4-canonical-history-change')
            conn.execute('INSERT INTO smarton_customer_boundary.ga4_core_review_ledger VALUES(%s,%s)',(i,pin))
        for role in sorted(ROLES):
            conn.execute(sql.SQL('ALTER ROLE {} PASSWORD {}').format(sql.Identifier(role),sql.Literal(passwords[role])))
            conn.execute(sql.SQL('GRANT CONNECT ON DATABASE smarton TO {}').format(sql.Identifier(role)))
        need(conn.execute(guard).fetchone()==(True,),'ga4-exact-catalog')
        need(history(conn)==prior,'ga4-canonical-history-change')
    return {'applied':True,'networkRoles':6,'proposals':3,'canonicalPromotion':False,'actualGoogle':False}

def main():
    import psycopg
    need(len(sys.argv)==1 and os.environ.get('SMARTON_GA4_PRODUCT_SCHEMA_APPROVED')=='1'
         and (os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(UID,UID,UID,UID),'ga4-operator-identity')
    need(not any(k.startswith(('PG','POSTGRES_','DATABASE_','OPENAI_','DEEPSEEK_','HIGGSFIELD_','GOOGLE_')) for k in os.environ),'ga4-forbidden-environment')
    st=Path('/var/run/postgresql/.s.PGSQL.5432').lstat()
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid==70,'ga4-private-local-socket')
    digest,passwords=parse(sys.stdin.buffer.read(4097))
    with psycopg.connect(host='/var/run/postgresql',port=5432,dbname='smarton',user='smarton_admin',
                         sslmode='disable',connect_timeout=5,autocommit=False) as conn:
        result=install(conn,digest,passwords)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':
    try:main()
    except Exception:
        print('GA4 fresh product role/schema operator rejected',file=sys.stderr)
        raise SystemExit(1)
