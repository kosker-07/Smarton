"""Exact review candidate for a dedicated empty owner-local cluster.

No canonical ledger advance, production approval, or provider access.
Caller must independently supply a trusted cluster identity; only the fixed
local endpoint is allowed. This is not the canonical migration authority.
"""
import json
from pathlib import Path
from psycopg import sql, Rollback
from internal.db.profile_migration import _scram
from internal.db.a13_migration import _history
from internal.db.a13_source_migration import _verified
from internal.db.role_release_review import load_review_plan,canonical,digest,need,capture_catalog,intact

DB='smarton_owner_local_074'
HOST='smarton-owner-local-074-db'
ADMIN='smarton_local_074_admin'
EXPECTED={'catalogSHA256':'2be442fe78c4068a6d1b35b840c7b87297dd38d5f630ffdb382a624a37cc9f96',
          'effectiveACLSHA256':'564cafac207b235e9db05f26407e4659e6603c2b69201ee0f07e41309e080687',
          'roleCount':48,'existingRoles':3}
MANIFEST='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'
DOC='73ce96daa05cacb12e2c219d7a1ba75318b95bd4a367433909ae8186a5d99de2'
BODY='99516f33b76d7bae0ab7abfa68ac13f46e8e111479d3ed0967b03e2dac368504'
PINS_RAW='70eddf8141a19fd5f705438c8810e2387742b0d191baeae0221bfd851b6ee28f'
PINS_CANONICAL='640ec4b67911e7772e7be51054ce549f097c3b0dd9d3c662bc48404483e13017'

def plan_load(root):
    root=Path(root)
    plan=load_review_plan(root/'deploy/smarton/role-release-069.review.json',
        root/'internal/db',expected_manifest_sha=MANIFEST)
    raw=(root/'tests/postgres/role-release-069-final-prosrc.review.json').read_bytes()
    pins=json.loads(raw)
    validate(plan,pins)
    need(digest(raw)==PINS_RAW,'local074_raw_prosrc')
    return plan,pins

def validate(plan,pins):
    intact(plan)
    need(digest(canonical(plan.document))==DOC and digest(canonical(plan.source_bodies))==BODY
         and len(plan.source_bodies)==31 and len(plan.document['roles'])==48,'local074_exact_plan')
    need(type(pins)is dict and len(pins)==84 and digest(canonical(pins))==PINS_CANONICAL,'local074_prosrc')
    need(plan.document['state']=='REVIEW_ONLY_PENDING_FINAL' and all(plan.document[k] is None
        for k in ('approvedReleaseCommit','expectedCatalogSHA256','expectedEffectiveACLSHA256')),'local074_never_production')

def endpoint(db,cluster_id):
    need(type(cluster_id)is str and cluster_id.isdigit() and 10<=len(cluster_id)<=25,'local074_independent_cluster_pin')
    need(db.info.host==HOST and db.info.dbname==DB and db.info.user==ADMIN and db.info.port==5432
        and db.info.get_parameters().get('sslmode')=='verify-full' and not db.autocommit
        and db.info.transaction_status.name=='IDLE','local074_private_endpoint')

def identity(db,cluster_id):
    row=db.execute("SELECT current_database(),current_user,session_user,rolsuper,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),current_setting('server_version_num')::int/10000,(SELECT system_identifier::text FROM pg_control_system()) FROM pg_roles WHERE rolname=current_user").fetchone()
    need(row==(DB,ADMIN,ADMIN,True,True,16,cluster_id),'local074_cluster_identity')

def verify_catalog(db,plan,pins,prior):
    need(capture_catalog(db,plan)==EXPECTED,'local074_catalog_acl_drift')
    for sig,sha in pins.items():
        row=db.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex'),pg_get_userbyid(proowner) FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()
        need(row==(sha,'profile_owner' if sig.startswith('profile_v1.') else 'snapshot_owner'),'local074_prosrc_or_owner_drift')
    need(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==prior,'local074_ledger_mutation')

def apply(db,plan,pins,passwords,cluster_id,*,rollback_only,prior_ledger_sha=None):
    validate(plan,pins);endpoint(db,cluster_id)
    need(type(rollback_only)is bool,'local074_explicit_mode')
    with db.transaction() as tx:
        identity(db,cluster_id)
        prior,n=_history(db);_verified(db,prior,n)
        ledger_sha=digest(canonical(prior))
        if not rollback_only:need(prior_ledger_sha==ledger_sha,'local074_no_commit_without_matching_rehearsal')
        if prior_ledger_sha is not None:need(prior_ledger_sha==ledger_sha,'local074_prior_ledger_drift')
        tables=db.execute("SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p') ORDER BY 1,2").fetchall()
        for schema,name in tables:
            if (schema,name)==('snapshot_v1','schema_migrations'):continue
            if (schema,name)==('snapshot_v1','recovery_control'):
                need(db.execute('SELECT singleton,state FROM snapshot_v1.recovery_control').fetchall()==[(True,'OPEN')],'local074_base_recovery_control')
                continue
            need(db.execute(sql.SQL('SELECT NOT EXISTS(SELECT 1 FROM {}.{})').format(sql.Identifier(schema),sql.Identifier(name))).fetchone()==(True,),'local074_nonempty_base')
        roles=plan.document['roles']
        need(type(passwords)is dict and set(passwords)==set(roles) and all(type(x)is str for x in passwords.values())
            and len(set(passwords.values()))==len(roles),'local074_password_inventory')
        need(db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(sorted(roles),)).fetchone()==(0,),'local074_existing_roles')
        for role,spec in roles.items():
            pw=passwords[role]
            need(32<=len(pw)<=1024 and pw.isascii() and all(33<=ord(x)<=126 for x in pw),'local074_role_password')
            db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(pw))))
            db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(DB),sql.Identifier(role)))
            if spec['zeroParameterLogging']:
                for setting in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                    db.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(setting)))
        for _,_,body in plan.source_bodies:
            db.execute(body,prepare=False);db.execute('RESET ROLE')
        verify_catalog(db,plan,pins,prior)
        if rollback_only:raise Rollback(tx)
    return {'catalog':dict(EXPECTED),'priorLedgerSHA256':ledger_sha,'rollbackOnly':rollback_only,'productionApproved':False}

def verify(db,plan,pins,cluster_id,prior_ledger_sha):
    validate(plan,pins);endpoint(db,cluster_id)
    with db.transaction():
        identity(db,cluster_id)
        prior,n=_history(db)
        # Exact canonical prefix is checked by _history. The old 024 verifier
        # would reject the subsequent proposal catalog, so retain its exact
        # pre-operator ledger digest instead of overwriting its approval.
        need(len(prior)==n+4 and prior[-1][0]=='024_a13_ga4_source_lineage'
            and digest(canonical(prior))==prior_ledger_sha,'local074_prior_ledger_drift')
        verify_catalog(db,plan,pins,prior)
    return {'catalog':dict(EXPECTED),'priorLedgerSHA256':prior_ledger_sha,'productionApproved':False}
