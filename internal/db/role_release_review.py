"""Review-only release materials. No canonical migration/ledger activation API.
A final independently accepted manifest must be pinned by the release operator;
this module never derives approval from a running database.
"""
from hashlib import sha256
from pathlib import Path
import json,re,os
from dataclasses import dataclass

HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
SOURCE=re.compile(r'(?:0(?:2[5-9]|3[0-9]|4[0-9])_[a-z0-9_]+\.proposal\.sql|044_gm_shared_union\.integration\.sql|051_gm_final_review\.proposal\.sql|054_gm_final_customer_status\.proposal\.sql|059_gm_review_source_role\.proposal\.sql|061_play_country_receipt\.proposal\.sql|063_play_customer_status\.proposal\.sql|064_apple_live_receipt\.proposal\.sql|067_gm_customer_draft\.proposal\.sql|069_gm_projector_producer\.proposal\.sql)',re.ASCII)
ROLE=re.compile(r'[a-z][a-z0-9_]{1,62}',re.ASCII)
SIG=re.compile(r'(?:snapshot_v1|profile_v1)\.[a-z0-9_]+\((?:[a-z0-9_]+(?: [a-z0-9_]+)*(?:\[\])?(?:, ?[a-z0-9_]+(?: [a-z0-9_]+)*(?:\[\])?)*)?\)',re.ASCII)
class ReleaseBlocked(ValueError):pass

def need(value,reason):
    if not value:raise ReleaseBlocked(reason)

def digest(raw):return sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ReleaseBlocked('duplicate_manifest_key')
        out[k]=v
    return out

def source_body(raw):
    text=raw.decode('utf-8')
    # Exact reviewed 054 uses a compact transaction opening; split only its fixed literal prefix.
    # Raw digest is checked before source_body; all other wrappers remain strictly rejected.
    compact='-- 054 status-only after exact051.\nBEGIN;SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;\n'
    if text.startswith(compact):text=text.replace(compact,'-- 054 status-only after exact051.\nBEGIN;\nSET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;\n',1)
    compact059='-- 059 after exact 051 and 054, source-only reviewer role without final acceptance.\nBEGIN;SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;\n'
    if text.startswith(compact059):text=text.replace(compact059,'-- 059 after exact 051 and 054, source-only reviewer role without final acceptance.\nBEGIN;\nSET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;\n',1)
    compact067='-- 067 after exact 051/054/059; only sanitized current customer projection.\nBEGIN;SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;\n'
    if text.startswith(compact067):text=text.replace(compact067,compact067.replace('BEGIN;SET','BEGIN;\nSET',1),1)
    for header in ('-- 063 exact 061 source status; no raw customer fields, no write or provider access.\n','-- Additive review-only Apple Ads verified observation, after canonical 018+.\n-- Provision dedicated login roles independently; never startup/migration auto-adopt.\n'):
        compact=header+'BEGIN; SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;\n'
        if text.startswith(compact):
            text=header+'BEGIN;\nSET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;\n'+text[len(compact):]
            if header.startswith('-- Additive') and text.endswith('RESET ROLE;COMMIT;\n'):
                text=text[:-len('RESET ROLE;COMMIT;\n')]+'RESET ROLE;\nCOMMIT;\n'
    need(len(re.findall(r'^BEGIN;\s*$',text,re.M))==1 and len(re.findall(r'^COMMIT;\s*$',text,re.M))==1,'source_wrapper')
    need(re.search(r'^COMMIT;[^\S\n]*\n?\Z',text,re.M) is not None,'source_commit_position')
    return re.sub(r'^COMMIT;[^\S\n]*\n?\Z','',re.sub(r'^BEGIN;[^\S\n]*\n','',text,count=1,flags=re.M),count=1,flags=re.M)

@dataclass(frozen=True)
class ReviewPlan:
    document:dict
    source_bodies:tuple
    manifest_sha:str
    document_sha:str

def intact(plan):
    need(type(plan)is ReviewPlan and digest(canonical(plan.document))==plan.document_sha,'mutable_plan_drift')

def load_review_plan(manifest,source_dir,*,expected_manifest_sha,require_final=False):
    """Explicit manifest pin mandatory; review plans may compile for disposable tests only."""
    m=Path(manifest)
    need(m.is_file() and not m.is_symlink(),'manifest_file')
    raw=m.read_bytes();need(type(expected_manifest_sha)is str and HEX.fullmatch(expected_manifest_sha) and digest(raw)==expected_manifest_sha,'manifest_pin')
    obj=json.loads(raw,object_pairs_hook=unique)
    need(type(obj)is dict and obj.get('format')==1 and obj.get('canonicalParent')=='024_a13_ga4_source_lineage','manifest_format')
    need(obj.get('canonicalA13HelperPin')=='8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531','canonical_024_pin')
    need(type(obj.get('sources'))is list and len(obj['sources'])>0 and type(obj.get('roles'))is dict and len(obj['roles'])>0,'manifest_lists')
    roles=obj['roles']
    for role,spec in roles.items():
        need(ROLE.fullmatch(role) and type(spec)is dict and set(spec)=={'functions','tablePrivilegeException','zeroParameterLogging'},'role_shape')
        funcs=spec['functions']
        need(type(funcs)is list and funcs and all(type(f)is str and SIG.fullmatch(f) for f in funcs) and len(set(funcs))==len(funcs),'role_functions')
        need(type(spec['zeroParameterLogging'])is bool and type(spec['tablePrivilegeException'])is bool,'role_flags')
        need(not spec['tablePrivilegeException'] or role=='gm_evidence_approver','table_exception')
    seen=set();bodies=[]
    root=Path(source_dir).resolve()
    for entry in obj['sources']:
        need(type(entry)is dict and set(entry)=={'file','sha256','commit'},'source_shape')
        n,h,c=entry['file'],entry['sha256'],entry['commit']
        need(type(n)is str and SOURCE.fullmatch(n) and n not in seen and type(h)is str and HEX.fullmatch(h)
             and type(c)is str and re.fullmatch('[a-f0-9]{40}',c),'source_identity')
        p=root/n;need(p.is_file() and not p.is_symlink() and p.resolve().parent==root,'source_path')
        raw=p.read_bytes();need(digest(raw)==h,'source_pin:'+n)
        seen.add(n);bodies.append((n,h,source_body(raw)))
    if require_final:require_final_document(obj,seen)
    else:need(obj.get('state') in ('REVIEW_ONLY_PENDING_FINAL','INDEPENDENTLY_REVIEWED_FINAL'),'manifest_state')
    return ReviewPlan(obj,tuple(bodies),expected_manifest_sha,digest(canonical(obj)))

def require_final_document(obj,seen):
    need(obj.get('state')=='INDEPENDENTLY_REVIEWED_FINAL' and obj.get('pendingGates')==[],'not_final_approved')
    need({'044_gm_exact_worker.proposal.sql','044_gm_shared_union.integration.sql'}.issubset(seen),'missing_044')
    need('048_gm_strict_predecessor_gate.proposal.sql' in seen,'missing_048')
    need(all(type(obj.get(k))is str and HEX.fullmatch(obj[k]) for k in ('expectedCatalogSHA256','expectedEffectiveACLSHA256')),'missing_final_catalog_pins')
    need(type(obj.get('approvedReleaseCommit'))is str and re.fullmatch('[a-f0-9]{40}',obj['approvedReleaseCommit']),'missing_release_commit')

def require_fixture_db(db,*,expected_database,expected_admin):
    """Hard fixture boundary; prohibits accidental use by an operator/service."""
    need(os.environ.get('SMARTON_045_DISPOSABLE_ONLY')=='yes','fixture_opt_in')
    need(db.autocommit is False and db.info.transaction_status.name=='IDLE','fixture_not_idle')
    need(expected_admin=='smarton_ci' and re.fullmatch('smarton_[a-z0-9_]+',expected_database),'fixture_identity')
    need(db.info.host=='127.0.0.1' and int(db.info.port) in (55432,55433,55434),'fixture_endpoint')

def provision_fixture_roles(db,plan,passwords,*,expected_database):
    """Called only inside a disposable admin transaction, no existing-role adoption."""
    from psycopg import sql
    from internal.db.profile_migration import _scram
    intact(plan)
    need(os.environ.get('SMARTON_045_DISPOSABLE_ONLY')=='yes' and db.info.host=='127.0.0.1'
      and int(db.info.port) in (55432,55433,55434),'fixture_provision_endpoint')
    need(db.execute('SELECT current_database(),current_user,session_user,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()==(expected_database,'smarton_ci','smarton_ci',True),'fixture_provision_identity')
    roles=plan.document['roles']
    need(type(passwords)is dict and set(passwords)==set(roles) and len(set(passwords.values()))==len(roles),'fixture_passwords')
    need(all(type(v)is str and 32<=len(v)<=1024 and v.isascii() and all(33<=ord(c)<=126 for c in v) for v in passwords.values()),'fixture_passwords')
    need(db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(roles),)).fetchone()==(0,),'existing_role_collision')
    for role,spec in roles.items():
        db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(passwords[role]))))
        db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(expected_database),sql.Identifier(role)))
        if spec['zeroParameterLogging']:
            for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                db.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(name)))

def role_flags(db,plan):
    intact(plan)
    roles=plan.document['roles']
    rows=db.execute("""SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,
       NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
       has_database_privilege(r.rolname,current_database(),'CONNECT'),NOT has_database_privilege(r.rolname,current_database(),'CREATE,TEMPORARY')
       FROM pg_roles r WHERE rolname=ANY(%s) ORDER BY rolname""",(list(roles),)).fetchall()
    need(rows==[(r,True,False,False,False,False,False,False,True,True,True) for r in sorted(roles)],'fixture_role_flags')
    actual=db.execute("""SELECT r.rolname,s.setdatabase,s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole
      WHERE r.rolname=ANY(%s) ORDER BY r.rolname,s.setdatabase""",(list(roles),)).fetchall()
    expected=[(r,0,{'log_parameter_max_length=0','log_parameter_max_length_on_error=0'}) for r in sorted(roles) if roles[r]['zeroParameterLogging']]
    need([(r,d,set(c)) for r,d,c in actual]==expected,'fixture_role_logging')

def effective_acl(db,roles):
    """Read-only metadata, never data, password hashes, or raw evidence."""
    out={}
    for role in sorted(roles):
        fn=db.execute("""SELECT n.nspname||'.'||p.proname||'('||replace(oidvectortypes(p.proargtypes),' ','')||')'
          FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(%s,p.oid,'EXECUTE') ORDER BY 1""",(role,)).fetchall()
        table=db.execute("""SELECT n.nspname,c.relname,priv FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
          CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) priv
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND has_table_privilege(%s,c.oid,priv) ORDER BY 1,2,3""",(role,)).fetchall()
        column=db.execute("""SELECT n.nspname,c.relname,a.attname,priv FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid JOIN pg_attribute a ON a.attrelid=c.oid
          CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) priv
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped
          AND has_column_privilege(%s,c.oid,a.attnum,priv) ORDER BY 1,2,3,4""",(role,)).fetchall()
        schemas=db.execute("""SELECT nspname,has_schema_privilege(%s,oid,'USAGE'),has_schema_privilege(%s,oid,'CREATE')
          FROM pg_namespace WHERE nspname IN ('snapshot_v1','profile_v1') ORDER BY nspname""",(role,role)).fetchall()
        out[role]={'functions':[row[0] for row in fn],'tables':table,'columns':column,'schemas':schemas}
    return out

def verify_new_roles(db,plan):
    role_flags(db,plan)
    observed=effective_acl(db,plan.document['roles'])
    for role,spec in plan.document['roles'].items():
        value=observed[role]
        # PostgreSQL render names for timestamptz are expanded in oidvectortypes.
        norm=lambda x:x.replace('timestampwithtimezone','timestamptz')
        need(set(map(norm,value['functions']))==set(map(norm,spec['functions'])),'function_acl:'+role)
        need(all(not create for _,_,create in value['schemas']),'schema_create:'+role)
        if not spec['tablePrivilegeException']:need(not value['tables'] and not value['columns'],'direct_table_acl:'+role)
        else:
            need(set(value['tables'])=={('snapshot_v1','gm_evidence_bundle','SELECT'),('snapshot_v1','gm_evidence_handoff','SELECT'),('snapshot_v1','gm_evidence_handoff','INSERT')},'gm_approver_table_acl')
            bundle_insert={'tenant_id','subject','job_id','worker_actor','scope_grant_id','brand_version','brand_sha256','goal_version','goal_sha256','period_start','owner_cap_minor','server_receipt_sha256','customer_cap_minor','expires_at','model_input_authorized'}
            for schema,table,col,priv in value['columns']:
                need(schema=='snapshot_v1' and table in ('gm_evidence_bundle','gm_evidence_handoff') and (priv=='SELECT' or (priv=='INSERT' and (table=='gm_evidence_handoff' or col in bundle_insert)) or (priv=='UPDATE' and table=='gm_evidence_bundle' and col=='active')),'gm_approver_column_acl')
            need({col for schema,tab,col,priv in value['columns'] if tab=='gm_evidence_bundle' and priv=='INSERT'}==bundle_insert,'gm_approver_exact_insert')
            need({col for schema,tab,col,priv in value['columns'] if tab=='gm_evidence_bundle' and priv=='UPDATE'}=={'active'},'gm_approver_exact_update')
    return observed

def capture_catalog(db,plan):
    from internal.db.profile_migration import _combined
    # This is evidence for independent review; never use the observed result
    # to self-authorize adoption or rewrite an approved manifest.
    metadata=verify_new_roles(db,plan)
    existing=effective_acl(db,('role_attempt_runtime','production_grant_issuer','production_provider_approver'))
    for role,sigs in plan.document['existingRoleAddedFunctions'].items():
        need(set(sigs).issubset(set(existing[role]['functions'])),'existing_role_missing_function')
    pin=db.execute("""SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)')""").fetchone()
    need(pin==(plan.document['canonicalA13HelperPin'],),'canonical_024_helper_changed')
    return {'catalogSHA256':_combined(db),'effectiveACLSHA256':digest(canonical({'new':metadata,'existing':existing})),'roleCount':len(metadata),'existingRoles':len(existing)}

def verify_final_catalog(db,plan):
    intact(plan)
    require_final_document(plan.document,{n for n,_,_ in plan.source_bodies})
    result=capture_catalog(db,plan)
    need(result['catalogSHA256']==plan.document.get('expectedCatalogSHA256') and result['effectiveACLSHA256']==plan.document.get('expectedEffectiveACLSHA256'),'final_catalog_drift')
    return result
