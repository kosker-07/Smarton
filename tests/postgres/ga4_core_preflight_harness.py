"""Disposable PG16 and distinct SCRAM+mTLS peers, not real consent/provider use."""
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

import psycopg
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.connectors.marketing_reports import GOOGLE, MarketingBinding
from internal.db.migration_authority import migrate

ROOT = pg.ROOT
READER = "ga4_core_preflight_reader"
REVIEWER = "ga4_core_consent_reviewer"
HOST = "smarton-customer-db.railway.internal"
MOUNT = Path("/run/secrets")
PEM = Path(os.environ["CORE_FIXTURE_PKI"])
UP = ROOT/"internal/db/ga4_core_collector_preflight_v1.proposal.sql"
DOWN = ROOT/"internal/db/ga4_core_collector_preflight_v1_down.proposal.sql"
checks = []


def expect(name, got, want):
    if got != want:
        raise AssertionError(name + ": " + repr(got)[:300])
    if name in checks:
        raise AssertionError("duplicate check")
    checks.append(name)


def denied(name, call, code="42501"):
    try:
        call()
    except psycopg.Error as exc:
        expect(name, exc.sqlstate, code)
    else:
        raise AssertionError(name+" did not deny")


def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=("127.0.0.1","5432","smarton_ci","core_preflight_disposable_test_only"):
        raise AssertionError("isolated fixture only")
    sys.path.insert(0,str(ROOT/"deploy"/"smarton"))
    from roles import CANONICAL
    pg.ROLES.update({r:"fixture_"+secrets.token_hex(24) for r in (*CANONICAL,READER,REVIEWER)})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def mtls(role, alternate=False, cert=True):
        params=dict(host=HOST,port=5432,user=role,password=pg.ROLES[role],dbname=pg.DB,sslmode="verify-full",
                    sslrootcert=str(PEM/"ca.pem"),connect_timeout=3)
        if cert:
            label="alternate" if alternate else role
            params.update(sslcert=str(PEM/(label+".crt")),sslkey=str(PEM/(label+".key")))
        return psycopg.connect(**params)
    def admin(q,args=()):
        with pg.admin_connect(pg.DB) as c:return c.execute(q,args).fetchall()
    def owner_file(path):
        with db("snapshot_owner") as c:c.execute(path.read_text(),prepare=False)
    def role_file(path):
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as c:c.execute(path.read_text(),prepare=False)
    with db("snapshot_owner") as c:migrate(c,expected_database=pg.DB)
    pg.seed()
    tenant,subject,actor="Lale","Okur","FixtureIndependentReviewer"
    until=int(time.time())+3600
    with db("snapshot_seed") as c:
        pg.bind(c,tenant)
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'ga4_core_consent_reviewer',true)",(tenant,actor))
    def bind(c):
        pg.bind(c,tenant)
        c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    inv=MarketingBinding(tenant,GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",1,1)
    with db("connector_seed") as c:
        bind(c)
        c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase','acct','property:read:sessions',1,%s)",(tenant,subject,until))
    with db("ga4_binding_approver") as c:
        bind(c)
        c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,'acct',1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(tenant,subject,inv.fingerprint))
    role_file(ROOT/"internal/db/ga4_answer_stream_v1.proposal.sql")
    role_file(ROOT/"internal/db/ga4_setup_proof_v1.proposal.sql")
    ref=sha256(b"ga4-mvp-viewer").digest()
    def credential(g,active=True):
        with db("ga4_binding_approver") as c:
            bind(c)
            c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,'acct',1,1,'222','333',%s,%s,%s,clock_timestamp()+interval '1 hour')",(tenant,subject,g,ref,active))
    credential(1)
    before=admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation")
    role_file(UP)
    owner_file(DOWN)
    role_file(UP)
    expect("empty_rollback_reapply",admin("SELECT count(*) FROM snapshot_v1.ga4_core_preflight_scope"),[(0,)])
    def peer(role,alternate=False):
        with mtls(role,alternate) as c:
            return c.execute("""SELECT sha256(convert_to(jsonb_build_array(client_dn,client_serial::text,issuer_dn)::text,'UTF8'))
              FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl AND client_dn IS NOT NULL AND issuer_dn IS NOT NULL AND client_serial>0""").fetchone()[0]
    service_peer=peer(READER); reviewer_peer=peer(REVIEWER); alternate_peer=peer(READER,True)
    expect("distinct_authenticated_mtls_peers",len({service_peer,reviewer_peer,alternate_peer}),3)
    try:
        with mtls(READER,cert=False):pass
    except psycopg.OperationalError:checks.append("missing_mtls_certificate_denied")
    else:raise AssertionError("client cert not required")
    fields=(tenant,subject,actor,"acct",1,1,inv.fingerprint.hex(),1,ref.hex(),"222","333","Android","UTC",service_peer.hex(),reviewer_peer.hex())
    with db("snapshot_owner") as c:
        scope=c.execute("""SELECT sha256(convert_to(jsonb_build_array('ga4-core-preflight-v1',%s::text,%s::text,%s::text,%s::text,%s::bigint,%s::bigint,%s::text,%s::bigint,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text)::text,'UTF8'))""",fields).fetchone()[0]
        c.execute("""INSERT INTO snapshot_v1.ga4_core_preflight_scope VALUES(true,%s,%s,%s,%s,%s,%s,'acct',1,1,%s,1,%s,'222','333','Android','UTC')""",
                  (scope,service_peer,reviewer_peer,tenant,subject,actor,inv.fingerprint,ref))
    witness=sha256(b"fictional-reviewed-consent-commitment-not-mfa").digest()
    def record(g,expiry=None,expected=scope,role=REVIEWER):
        with mtls(role) as c:
            return c.execute("SELECT snapshot_v1.ga4_core_record_review(%s,%s,%s,%s)",(expected,g,witness,expiry or datetime.now(timezone.utc)+timedelta(minutes=5))).fetchone()[0]
    def revoke(g):
        with mtls(REVIEWER) as c:return c.execute("SELECT snapshot_v1.ga4_core_revoke_review(%s,%s)",(scope,g)).fetchone()[0]
    def status(g,expected=scope,alternate=False):
        with mtls(READER,alternate) as c:return c.execute("SELECT snapshot_v1.ga4_core_preflight_status(%s,%s)",(expected,g)).fetchone()[0]
    def put(name,value):
        path=MOUNT/name;path.write_text(value);path.chmod(0o600)
    for src,dest in (("ca.pem","ga4-core-db-ca.pem"),(READER+".crt","ga4-core-preflight.crt"),(READER+".key","ga4-core-preflight.key")):
        put(dest,(PEM/src).read_text())
    def config(g,expected=scope,peer_sha=service_peer):
        put("ga4-core-preflight.json",json.dumps({"scopeSha256":expected.hex(),"peerSha256":peer_sha.hex(),"reviewGeneration":g}))
    def dsn(host=HOST):
        put("ga4-core-preflight-dsn",f"host={host} port=5432 dbname={pg.DB} user={READER} password={pg.ROLES[READER]} sslmode=verify-full sslrootcert=/run/secrets/ga4-core-db-ca.pem sslcert=/run/secrets/ga4-core-preflight.crt sslkey=/run/secrets/ga4-core-preflight.key connect_timeout=3")
    dsn()
    config(1)
    def startup(enabled="1",extra=None):
        env={k:v for k,v in os.environ.items() if not k.startswith(("PG","SMARTON_"))}
        env.update(SMARTON_GA4_CORE_PREFLIGHT_ENABLE=enabled,SMARTON_DATABASE=pg.DB,PYTHONDONTWRITEBYTECODE="1")
        env.update(extra or {})
        p=subprocess.run([sys.executable,"-B","-m","internal.runtime.ga4_core_preflight"],cwd=ROOT,env=env,
                         text=True,capture_output=True,timeout=20)
        if p.stderr:
            raise AssertionError("diagnostic leaked")
        return p.returncode,p.stdout.strip()
    expect("entry_default_disabled",startup("0"),(0,"DISABLED"))
    expect("entry_missing_review",startup(),(2,"HOLD"))
    expect("review_wrong_scope",record(1,expected=b"x"*32),False)
    expect("review_ttl_limit",record(1,expiry=datetime.now(timezone.utc)+timedelta(hours=1)),False)
    denied("collector_cannot_issue_review",lambda:record(1,role=READER))
    observed=record(1)
    if not observed:
        signatures=["snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz)",
                    "snapshot_v1.ga4_core_preflight_current(snapshot_v1.ga4_core_preflight_scope)"]
        definitions=[admin("SELECT pg_get_functiondef(%s::regprocedure)",(sig,))[0][0] for sig in signatures]
        record_sql=definitions[0].replace(" SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_bound(expected);",
        """ RAISE NOTICE 'core diagnostic acl % peer % scope %',snapshot_v1.ga4_core_preflight_acl(),
            (SELECT snapshot_v1.ga4_core_peer_sha256() IS NOT DISTINCT FROM s.reviewer_peer_sha256 FROM snapshot_v1.ga4_core_preflight_scope s WHERE s.singleton),
            (SELECT EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_preflight_scope s WHERE s.scope_sha256=expected));
          SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_bound(expected);
          RAISE NOTICE 'core diagnostic bound %',FOUND;""",1)
        source_sql=definitions[1].replace(" IF NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;", " RAISE NOTICE 'core recovery %',snapshot_v1.recovery_is_open(); IF NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;")
        source_sql=source_sql.replace(" IF NOT FOUND THEN RETURN false; END IF;", " RAISE NOTICE 'core member found %',FOUND; IF NOT FOUND THEN RETURN false; END IF;")
        source_sql=source_sql.replace(" IF NOT FOUND OR g.generation", " RAISE NOTICE 'core grant found %, active %',FOUND,g.active; IF NOT FOUND OR g.generation")
        source_sql=source_sql.replace(" IF NOT FOUND OR NOT b.active", " RAISE NOTICE 'core binding found %, active %',FOUND,b.active; IF NOT FOUND OR NOT b.active")
        source_sql=source_sql.replace(" RETURN FOUND AND c.active", " RAISE NOTICE 'core credential found %, active %',FOUND,c.active; RETURN FOUND AND c.active")
        try:
            with db("snapshot_owner") as c:
                c.execute(record_sql);c.execute(source_sql)
            with mtls(REVIEWER) as c:
                c.add_notice_handler(lambda n: print(n.message_primary))
                c.execute("SELECT snapshot_v1.ga4_core_record_review(%s,%s,%s,%s)",(scope,1,witness,datetime.now(timezone.utc)+timedelta(minutes=5)))
        finally:
            with db("snapshot_owner") as c:
                for definition in definitions:c.execute(definition)
    expect("independent_reviewer_records_only_metadata",observed,True)
    expect("actual_verified_peer_sql_only_metadata",status(1),"METADATA_MATCHED_EXECUTION_HOLD")
    expect("actual_one_shot_mtls_entry_still_hold",startup(),(2,"METADATA_MATCHED_EXECUTION_HOLD"))
    # Test exactly the separately built nonroot image with read-only fixture
    # mounts and local private DB, never a customer/owner/provider credential.
    image_mount=Path(os.environ["CORE_IMAGE_MOUNT"])
    subprocess.run(["sudo","install","-d","-m","0700","-o","65534","-g","65534",str(image_mount)],check=True)
    for name in ("ga4-core-preflight.json","ga4-core-preflight-dsn","ga4-core-db-ca.pem","ga4-core-preflight.crt","ga4-core-preflight.key"):
        subprocess.run(["sudo","install","-m","0600","-o","65534","-g","65534",str(MOUNT/name),str(image_mount/name)],check=True)
    image=subprocess.run(["docker","run","--rm","--network","host","--add-host",HOST+":127.0.0.1",
      "--mount",f"type=bind,src={image_mount},dst=/run/secrets,readonly",
      "-e","SMARTON_GA4_CORE_PREFLIGHT_ENABLE=1","-e","SMARTON_DATABASE="+pg.DB,
      "smarton-core-preflight-fixture"],capture_output=True,text=True,timeout=30)
    expect("actual_nonroot_image_mtls_entry_still_hold",(image.returncode,image.stdout.strip(),image.stderr),(2,"METADATA_MATCHED_EXECUTION_HOLD",""))
    expect("new_peer_same_login_denied",status(1,alternate=True),"HOLD")
    expect("wrong_scope_denied",status(1,b"x"*32),"HOLD")
    expect("unapproved_generation_denied",status(2),"HOLD")
    config(1,peer_sha=alternate_peer)
    expect("entry_wrong_peer",startup(),(2,"HOLD"))
    config(1)
    dsn("smarton-db.railway.internal")
    expect("entry_owner_cluster_denied",startup(),(2,"HOLD"))
    dsn()
    expect("entry_collection_flag_never_enable",startup(extra={"SMARTON_GA4_CORE_COLLECT_ENABLE":"1"}),(2,"HOLD"))
    expect("entry_libpq_environment_denied",startup(extra={"PGSERVICE":"unexpected"}),(2,"HOLD"))
    key=MOUNT/"ga4-core-preflight.key";key.chmod(0o644)
    try:expect("entry_insecure_tls_key_denied",startup(),(2,"HOLD"))
    finally:key.chmod(0o600)
    def raw(role,q,args=()):
        with mtls(role) as c:return c.execute(q,args).fetchone()
    denied("metadata_reader_no_table",lambda:raw(READER,"SELECT * FROM snapshot_v1.ga4_core_preflight_scope"))
    denied("metadata_reader_no_customer_session",lambda:raw(READER,"SELECT * FROM snapshot_v1.customer_session"))
    denied("metadata_reader_no_source_append",lambda:raw(READER,"SELECT snapshot_v1.ga4_append_proven(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)"))
    denied("reviewer_no_reader_status",lambda:raw(REVIEWER,"SELECT snapshot_v1.ga4_core_preflight_status(%s,1)",(scope,)))
    def owner(q):
        with db("snapshot_owner") as c:c.execute(q)
    owner("GRANT SELECT ON snapshot_v1.ga4_live_observation TO ga4_core_preflight_reader")
    try:
        expect("metadata_extra_acl_denied_sql",status(1),"HOLD")
        expect("metadata_extra_acl_denied_entry",startup(),(2,"HOLD"))
    finally:owner("REVOKE SELECT ON snapshot_v1.ga4_live_observation FROM ga4_core_preflight_reader")
    sig="snapshot_v1.ga4_core_preflight_status(bytea,bigint)"
    original=admin("SELECT pg_get_functiondef(%s::regprocedure)",(sig,))[0][0]
    changed=original.replace("DECLARE x", "-- fixture-only drift\nDECLARE x",1)
    assert original!=changed
    owner(changed)
    try:expect("entry_rejects_function_body_drift",startup(),(2,"HOLD"))
    finally:owner(original)
    expect("review_revoked",revoke(2),True)
    expect("revoked_review_stays_hold",startup(),(2,"HOLD"))
    # A new independently reviewed short-lived attestation cannot authorize
    # after expiry. Metadata is still not a provider execution permit.
    expect("independent_reviewer_reenrolls_metadata",record(3,expiry=datetime.now(timezone.utc)+timedelta(seconds=2)),True)
    config(3)
    time.sleep(2.2)
    expect("expired_metadata_denied",startup(),(2,"HOLD"))
    expect("new_current_review",record(4),True)
    config(4)
    expect("current_generation",startup(),(2,"METADATA_MATCHED_EXECUTION_HOLD"))
    credential(2,False)
    expect("credential_generation_revoked_real_pg",startup(),(2,"HOLD"))
    expect("review_denied_when_source_stale",record(5),False)
    denied("populated_rollback_refused",lambda:owner_file(DOWN),code="P0001")
    expect("no_observation_rows_added",admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),before)
    expect("service_login_only_metadata",admin("""SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND has_function_privilege('ga4_core_preflight_reader',p.oid,'EXECUTE')"""),[(1,)])
    expect("no_provider_key_mounted",(MOUNT/"smarton-ga4-service-account.json").exists(),False)
    print(json.dumps({"checks":checks,"passed":len(checks),"failed":0,"actual_pg16":True,"distinct_mtls_peers":3,
            "external_provider_calls":0,"actual_consent_verified":False,"actual_mfa_verified":False,
            "execution_authorized":False,"production":False},sort_keys=True))

if __name__=="__main__":main()
