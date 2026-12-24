"""Disposable two-cluster PG16 backup/restore with strict canonical validation."""
import json,os,stat,subprocess,sys,tempfile,time,secrets
from hashlib import sha256
from datetime import date
from pathlib import Path
import psycopg
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"reliability"))
import w07_service_harness as pg
from restore_evidence import fixture_ports,summary
from internal.db.migration_authority import migrate,_PLAN,_catalog_fingerprint
from internal.contracts.service import Context,Submission
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,SessionUnavailable
from internal.auth.postgres import PostgresSnapshotReader
from internal.auth.snapshots import Principal
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_digest
from internal.queue.postgres import PostgresQueue,Lease,QueueStorageError
from internal.recovery.quarantine import RecoveryQuarantine
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob

def h(value):return sha256(value.encode()).hexdigest()

def main():
    source,target=fixture_ports(pg.PORT,os.environ.get("RESTORE_PGPORT"),pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)
    pg.ROLES.update({role:"restore_fixture_"+role for role in (
      "queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
      "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
      "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor","role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    def db(port,role,dbname=pg.DB,autocommit=False):
        return psycopg.connect(host="127.0.0.1",port=port,dbname=dbname,user=role,
            password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else pg.ROLES[role],
            autocommit=autocommit,connect_timeout=3)
    def factory(port,role):return lambda:db(port,role)
    def provision(port):
        with db(port,pg.ADMIN_USER,"postgres",True) as conn:
            version=conn.execute("SHOW server_version_num").fetchone()[0]
            expect("pg16_"+str(port),160000<=int(version)<170000,True)
            cluster=conn.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0]
            expect("fresh_roles_"+str(port),conn.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(list(pg.ROLES),)).fetchone()[0],0)
            expect("fresh_database_"+str(port),conn.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(pg.DB,)).fetchone()[0],0)
            for role,password in pg.ROLES.items():
                conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(
                    sql.Identifier(role),sql.Literal(password)))
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(sql.Identifier(pg.DB)))
            # Exact role flags and no memberships, separately on each cluster.
            rows=conn.execute("""SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,
                NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
                FROM pg_roles r WHERE rolname=ANY(%s) ORDER BY rolname""",(list(pg.ROLES),)).fetchall()
            expect("restricted_roles_"+str(port),rows,[(r,True,False,False,False,False,False,False,True) for r in sorted(pg.ROLES)])
            return cluster
    a,b=provision(source),provision(target)
    expect("distinct_clusters",a!=b,True)
    with db(source,"snapshot_owner") as conn:
        expect("source_canonical",migrate(conn,expected_database=pg.DB)["applied"],[v for v,_,_ in _PLAN])
    pg.seed()
    l=Context("Lale","Okur",True,True);c=Context("Çam","Okur",True,True)
    for tenant in ("Lale","Çam"):
        with db(source,"snapshot_seed") as conn:
            pg.bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
            for person,role in (("producer","artifact_producer_GM"),("reviewer","artifact_reviewer_A15"),
                                ("tester","artifact_evidence"),("consumer","artifact_producer_A03")):
                conn.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,person,role))
    def sessions(port):return PostgresSessionAuthority(factory(port,"session_resolver"),factory(port,"session_issuer"),
        factory(port,"session_revoker"),expected_database=pg.DB)
    def queue(port):return PostgresQueue(factory(port,"queue_runtime"),factory(port,"queue_reviewer"))
    def budget(port):return BudgetAuthority(factory(port,"budget_runtime"),factory(port,"budget_receipt_issuer"),
        factory(port,"budget_reconciler"),expected_database=pg.DB)
    def artifacts(port):return ArtifactAuthority(factory(port,"artifact_writer"),factory(port,"artifact_evidence_writer"),
        factory(port,"artifact_reviewer"),factory(port,"artifact_reader"),expected_database=pg.DB)
    auth=sessions(source)
    active=auth.issue(VerifiedIdentity("Lale","Okur",True));revoked=auth.issue(VerifiedIdentity("Çam","Okur",True))
    expect("fixture_sessions",type(active) is str and type(revoked) is str,True)
    expect("fixture_revoke",auth.revoke_token(revoked),True)
    expect("fixture_read_session",auth.verify(active),l)
    q=queue(source)
    expect("fixture_queue",q.submit(l,"draft"),Submission.COMMITTED)
    expect("fixture_queue_cam",q.submit(c,"draft"),Submission.COMMITTED)
    expect("fixture_queue_claim",q.claim("Lale","Okur","draft","producer"),Lease(1))
    digest=h("fixture-draft")
    expect("fixture_queue_finish",q.finish("Lale","Okur","draft","producer",1,digest),True)
    actor=lambda name,role:ArtifactActor("Lale",name,role,True)
    producer=actor("producer","GM");reviewer=actor("reviewer","A15");tester=actor("tester","EVIDENCE");consumer=actor("consumer","A03")
    job=ArtifactJob("Okur","draft",1)
    ar=artifacts(source)
    expect("fixture_artifact",ar.record_draft(producer,job,"draft-receipt","GM_strategy",digest),"registered")
    target_receipt=ar.read(reviewer,job,"draft-receipt",review_target=True)
    expect("fixture_test",ar.record_verified_test(tester,job,"tests",h("fixture-test"),target_receipt,verified_test=True),"registered")
    evidence=ar.read(reviewer,job,"tests")
    expect("fixture_review",ar.record_independent_review(reviewer,job,"verdict",h("fixture-verdict"),
        target_receipt,evidence,"PASS",independently_verified=True),"registered")
    expect("fixture_queue_accept",q.accept("Lale","Okur","draft","reviewer",digest),True)
    expect("fixture_downstream",q.submit(l,"child",predecessor="draft"),Submission.COMMITTED)
    # Child remains PLANNED until after restore so a long dump cannot silently
    # invalidate its lease and mask artifact preservation evidence.
    expect("fixture_unknown_job",q.submit(l,"uncertain"),Submission.COMMITTED)
    expect("fixture_unknown_lease",q.claim("Lale","Okur","uncertain","worker",seconds=1),Lease(1))
    end=time.monotonic()+10
    while True:
        with db(source,"queue_runtime") as conn:
            pg.bind(conn,"Lale")
            due=conn.execute("SELECT lease_until<=statement_timestamp() FROM snapshot_v1.queue_job WHERE request_key='uncertain'").fetchone()[0]
        if due:break
        if time.monotonic()>end:raise AssertionError("fixture_lease_expiry")
        time.sleep(.1)
    expect("fixture_unknown_terminal",q.reconcile("Lale","Okur","uncertain",1,"unknown"),True)
    req=Request("uncertain-hold","operating",date(2026,12,1),"USD",25)
    ba=budget(source)
    expect("fixture_hold",ba.reserve(l,req,enabled=True).reason,"reserved")
    expect("fixture_unknown_hold",ba.mark_unknown(l,req).reason,"marked")
    store=PostgresAuthorizationChallenges(factory(source,"oidc_challenge_runtime"),expected_database=pg.DB)
    binding=secrets.token_urlsafe(32);provider="restore_fixture"
    challenge=store.begin(provider,binding,ttl=600)
    expect("fixture_challenge_exists",challenge is not None,True)
    args=dict(provider_ref=provider,browser_binding=binding,state=challenge.state,
              expected_nonce=challenge.nonce,pkce_verifier=challenge.pkce_verifier)
    claim=store.claim(**args)
    expect("fixture_claim_exists",claim is not None,True)
    expect("fixture_nonce_redeemed",claim.redeem_nonce(challenge.nonce),True)
    pending=store.begin(provider,binding,ttl=600)
    expect("fixture_pending_challenge",pending is not None,True)
    pending_args=dict(provider_ref=provider,browser_binding=binding,state=pending.state,
        expected_nonce=pending.nonce,pkce_verifier=pending.pkce_verifier)
    # All raw rows stay inside the database; compare deterministic per-table
    # count and digest and report only aggregate summary.
    def snapshot(port):
        with db(port,pg.ADMIN_USER) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            conn.execute("SET LOCAL TIME ZONE 'UTC'")
            conn.execute("SET LOCAL bytea_output='hex'")
            tables=conn.execute("""SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
              WHERE n.nspname='snapshot_v1' AND c.relkind='r' ORDER BY c.relname""").fetchall()
            rows=[]
            for (name,) in tables:
                count,digest=conn.execute(sql.SQL("""SELECT count(*),encode(sha256(convert_to(
                     coalesce(string_agg(to_jsonb(t)::text,E'\\n' ORDER BY to_jsonb(t)::text COLLATE "C"),''),'UTF8')),'hex')
                     FROM snapshot_v1.{} t""").format(sql.Identifier(name))).fetchone()
                rows.append((name,count,digest))
            return rows
    with db(source,"snapshot_owner") as conn:
        expect("source_catalog_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    captured=snapshot(source)
    def cli(command,port,archive):
        env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","TZ")}
        env["PGPASSWORD"]=pg.ADMIN_PASSWORD
        common=["--host=127.0.0.1","--port="+str(port),"--username="+pg.ADMIN_USER,"--dbname="+pg.DB,"--no-password"]
        args=common+(["--format=custom","--schema=snapshot_v1","--file="+str(archive)] if command=="pg_dump" else
                     ["--exit-on-error","--single-transaction",str(archive)])
        before=time.perf_counter()
        result=subprocess.run([command,*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
        if result.returncode!=0:raise AssertionError(command+"_failed")
        return round((time.perf_counter()-before)*1000,3)
    for command in ("pg_dump","pg_restore"):
        version=subprocess.run([command,"--version"],capture_output=True,text=True,timeout=5)
        expect(command+"_16",version.returncode==0 and " 16." in version.stdout,True)
    mode=os.umask(0o077)
    archive_path=None
    try:
        with tempfile.TemporaryDirectory(prefix="smarton-restore-") as temp:
            archive_path=Path(temp)/"fixture.dump"
            fd=os.open(archive_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            expect("private_dump_directory",stat.S_IMODE(Path(temp).stat().st_mode),0o700)
            dump_ms=cli("pg_dump",source,archive_path)
            size=archive_path.stat().st_size
            expect("private_dump_file",stat.S_IMODE(archive_path.stat().st_mode),0o600)
            expect("dump_not_empty",size>0,True)
            # Source is changed post-dump; target must reflect the completed dump point.
            expect("post_dump_source_mutation",q.submit(l,"post-dump"),Submission.COMMITTED)
            expect("post_dump_source_revocation",auth.revoke_token(active),True)
            post_dump_claim=store.claim(**pending_args)
            expect("post_dump_source_challenge_claimed",post_dump_claim is not None,True)
            expect("post_dump_source_challenge_redeemed",post_dump_claim.redeem_nonce(pending.nonce),True)
            expect("post_dump_source_differs",snapshot(source)!=captured,True)
            restore_ms=cli("pg_restore",target,archive_path)
            expect("restored_exact_hashes",snapshot(target),captured)
    finally:os.umask(mode)
    expect("dump_removed",archive_path is not None and not archive_path.exists(),True)
    # Diagnose exact fingerprint query rows without exporting their content.
    # ACL sets are normalized for diagnosis only, NEVER acceptance.
    categories=("namespace","relation","column","constraint","index","trigger","policy","routine")
    acl_index={0:2,1:5,2:7,7:6}
    def capture_catalog_on(conn):
        conn.execute("SET LOCAL search_path=pg_catalog,snapshot_v1")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        rows=[]
        class Capture:
            def execute(self,query):
                values=conn.execute(query).fetchall();rows.append(values)
                class Result:
                    def fetchall(self):return values
                return Result()
        exact=_catalog_fingerprint(Capture(),_PLAN[-1][0])
        normalized=[];effective_relations={}
        for i,category in enumerate(rows):
            if i not in acl_index:normalized.append(category);continue
            ix=acl_index[i];out=[]
            for row in category:
                if row[ix] is None:
                    acl=None   # Do not conflate implicit default and empty ACL.
                else:
                    acl=conn.execute("""SELECT pg_get_userbyid(grantor),
                        CASE WHEN grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee) END,
                        privilege_type,is_grantable FROM aclexplode(%s::aclitem[])
                        ORDER BY 1,2,3,4""",(row[ix],)).fetchall()
                out.append((*row[:ix],acl,*row[ix+1:]))
                if i==1:
                    # Relation default only: explicitly preserve null/raw
                    # status alongside effective privileges for diagnosis.
                    effective_relations[row[0]]=conn.execute("""SELECT pg_get_userbyid(grantor),
                        CASE WHEN grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee) END,
                        privilege_type,is_grantable
                        FROM aclexplode(coalesce(%s::aclitem[],acldefault('r',%s::regrole)))
                        ORDER BY 1,2,3,4""",(row[ix],row[2])).fetchall()
            normalized.append(out)
        ledger=conn.execute("SELECT catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version DESC LIMIT 1").fetchone()[0]
        return exact,ledger,rows,normalized,effective_relations
    def capture_catalog(port):
        with db(port,"snapshot_owner") as conn:
            return capture_catalog_on(conn)
    def hash_meta(value):
        return sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    source_fp,source_ledger,source_meta,source_normalized,source_effective=capture_catalog(source)
    target_fp,target_ledger,target_meta,target_normalized,target_effective=capture_catalog(target)
    diagnostics=[]
    for i,category in enumerate(categories):
        a,b=source_meta[i],target_meta[i];an,bn=source_normalized[i],target_normalized[i]
        diff=[]
        for j in range(max(len(a),len(b))):
            x=a[j] if j<len(a) else None;y=b[j] if j<len(b) else None
            if x==y:continue
            # Names are schema metadata, constrained to ordinary safe labels.
            label=(x or y)[0]
            if not isinstance(label,str) or not __import__("re").fullmatch(r"[A-Za-z0-9_]{1,128}",label):
                label=hash_meta(label)
            detail={"schema_object":label,"ordinal":j,"source_row_sha256":hash_meta(x),
                         "target_row_sha256":hash_meta(y),"acl_normalized_equal":
                         j<len(an) and j<len(bn) and an[j]==bn[j]}
            if i in acl_index and x is not None and y is not None:
                ix=acl_index[i]
                detail.update({"non_acl_fields_equal":x[:ix]+x[ix+1:]==y[:ix]+y[ix+1:],
                               "source_acl_null":x[ix] is None,"target_acl_null":y[ix] is None})
                if i==1 and x[0]==y[0]:
                    ae,be=source_effective[x[0]],target_effective[y[0]]
                    detail.update({"effective_owner_default_acl_equal":ae==be,
                                   "source_effective_acl_sha256":hash_meta(ae),"target_effective_acl_sha256":hash_meta(be),
                                   "effective_privilege_difference_count":len(set(ae).symmetric_difference(set(be)))})
            diff.append(detail)
        diagnostics.append({"category":category,"source_rows":len(a),"target_rows":len(b),
            "exact_equal":a==b,"acl_sets_equal":an==bn,"source_category_sha256":hash_meta(a),
            "target_category_sha256":hash_meta(b),"differences":diff[:30],"difference_count":len(diff)})
    print(json.dumps({"catalog_diagnostic_only":True,"source_fingerprint":source_fp,"target_fingerprint":target_fp,
         "source_matches_ledger":source_fp==source_ledger,"target_matches_ledger":target_fp==target_ledger,
         "ledger_matches":source_ledger==target_ledger,"categories":diagnostics},sort_keys=True),flush=True)
    # Exact restore exception: only the observed owner-only table
    # ACLs serialized as NULL by pg_restore. Never modify the ledger or
    # accept semantic normalization as a substitute for the strict hash.
    repair_tables={"artifact_receipt","budget","customer_session","oidc_challenge",
                   "outbox","reservation","schema_migrations"}
    # Exact 012 diagnostic run 51196645900/job 158128977642 proved only
    # role_attempt additionally differs (explicit owner ACL vs NULL, with
    # zero effective privilege differences and exact non-ACL metadata).
    if ("012_role_attempt_authority","012_role_attempt_authority_up.sql",
        "873c1e63d1388d05a14cf01061123935d4ac5b6741e5d94a01b9682730230f17") in _PLAN:
        repair_tables.add("role_attempt")
    # Actual exact #53 run 51201208894 / job 158144462015 confirmed
    # four additional explicit owner-default -> NULL ACL representations
    # (effective privileges identical; all other metadata byte exact).
    known_extensions=(
      (("014_production_provider_authority","014_production_provider_authority_up.sql",
        "2dd405aff6eceb5a677dee34a4e8b40664e7837a756b12937b4cd91d45ce5ac2"),("production_dispatch",)),
      (("015_ga4_observation","015_ga4_observation_up.sql",
        "c9757ac79a2df36dd349facd783b858a16ffddb37281909fe42ee104962ba215"),("ga4_live_observation","ga4_live_ok")),
      (("016_browser_session_generation","016_browser_session_generation_up.sql",
        "8abe3877031fc493cde9811c112b641eebd90dc6b60bfaf99daa8012828d8eee"),("browser_session_binding",)),
      # Exact #56 c37516ec run 51207878342 job 158166859563 observed
      # only these two extra 017 owner-default -> NULL relation ACLs.
      # 018 adds no additional representation allowance.
      (("017_customer_api_vault","017_customer_api_vault_up.sql",
        "6b5566bc3b06b6f4744d10c67c072c3b01931c17c58211a31d01f45de799c436"),
       ("customer_api_vault","tenant_model_allocation")))
    extra_tables=set()
    for pin,tables in known_extensions:
        if pin in _PLAN:extra_tables.update(tables)
    repair_tables.update(extra_tables)
    def normalize_owner_acl(conn):
        fp,ledger,meta,_,effective=capture_catalog_on(conn)
        if source_fp!=source_ledger or ledger!=source_ledger:
            raise ValueError("restore_ledger_mismatch")
        if fp==source_fp:return 0
        if any(source_meta[i]!=meta[i] for i in range(len(categories)) if i!=1):
            raise ValueError("restore_other_catalog_drift")
        if len(source_meta[1])!=len(meta[1]):
            raise ValueError("restore_relation_count_drift")
        changed=set()
        for expected,actual in zip(source_meta[1],meta[1]):
            if expected==actual:continue
            name=expected[0]
            if (name not in repair_tables or expected[:5]!=actual[:5]
                or expected[1:3]!=("r","snapshot_owner")
                or expected[5] is None or actual[5] is not None
                or source_effective[name]!=effective.get(name)
                or not effective[name]
                or any(grantor!="snapshot_owner" or grantee!="snapshot_owner"
                   for grantor,grantee,_,_ in effective[name])):
                raise ValueError("restore_unapproved_acl_drift")
            default=conn.execute("SELECT acldefault('r','snapshot_owner'::regrole)::text").fetchone()[0]
            if expected[5]!=default:
                raise ValueError("restore_nondefault_source_acl")
            changed.add(name)
        if changed!=repair_tables:
            raise ValueError("restore_unapproved_table_set")
        # Only original owner on isolated target; no privilege changes to
        # any application principal, no system catalog writes.
        if conn.execute("SELECT current_user,session_user").fetchone()!=("snapshot_owner","snapshot_owner"):
            raise ValueError("restore_not_owner")
        for name in sorted(changed):
            conn.execute(sql.SQL("GRANT ALL PRIVILEGES ON TABLE snapshot_v1.{} TO snapshot_owner").format(sql.Identifier(name)))
        after_fp,after_ledger,after_meta,_,after_effective=capture_catalog_on(conn)
        if (after_fp!=source_fp or after_ledger!=source_ledger or after_meta!=source_meta
                or after_effective!=source_effective):
            raise ValueError("restore_strict_fingerprint_mismatch")
        return len(changed)
    # Negative extra grant, same role and transaction as real normalization;
    # rollback removes deliberately injected test drift. No partial repair.
    with db(target,"snapshot_owner") as conn:
        conn.execute("GRANT SELECT ON snapshot_v1.customer_session TO queue_runtime")
        before=capture_catalog_on(conn)
        try:normalize_owner_acl(conn)
        except ValueError as error:expect("unauthorized_drift_rejected",str(error),"restore_unapproved_acl_drift")
        else:raise AssertionError("unauthorized_drift_accepted")
        expect("rejected_drift_catalog_unchanged",capture_catalog_on(conn),before)
        conn.rollback()
    expect("negative_test_rollback",capture_catalog(target), (target_fp,target_ledger,target_meta,target_normalized,target_effective))
    if "role_attempt" in repair_tables:
        with db(target,"snapshot_owner") as conn:
            conn.execute("GRANT SELECT ON snapshot_v1.role_attempt TO queue_runtime")
            before=capture_catalog_on(conn)
            try:normalize_owner_acl(conn)
            except ValueError as error:expect("role_attempt_unauthorized_drift_rejected",str(error),"restore_unapproved_acl_drift")
            else:raise AssertionError("role_attempt_unauthorized_drift_accepted")
            expect("role_attempt_rejected_catalog_unchanged",capture_catalog_on(conn),before)
            conn.rollback()
        expect("role_attempt_negative_rollback",capture_catalog(target),(target_fp,target_ledger,target_meta,target_normalized,target_effective))
    for table in sorted(extra_tables):
        with db(target,"snapshot_owner") as conn:
            conn.execute(sql.SQL("GRANT SELECT ON snapshot_v1.{} TO queue_runtime").format(sql.Identifier(table)))
            before=capture_catalog_on(conn)
            try:normalize_owner_acl(conn)
            except ValueError as error:expect(table+"_unauthorized_drift_rejected",str(error),"restore_unapproved_acl_drift")
            else:raise AssertionError("new_owner_acl_unauthorized_drift_accepted")
            expect(table+"_rejected_catalog_unchanged",capture_catalog_on(conn),before)
            conn.rollback()
        expect(table+"_negative_rollback",capture_catalog(target),(target_fp,target_ledger,target_meta,target_normalized,target_effective))
    with db(target,"snapshot_owner") as conn:
        repaired=normalize_owner_acl(conn)
        expect("only_verified_owner_acls_materialized",repaired,0 if target_fp==source_fp else len(repair_tables))
    expect("strict_catalog_identical_after_commit",capture_catalog(target)[0],source_fp)
    expect("all_effective_relation_privileges_preserved",capture_catalog(target)[4],target_effective)
    expect("all_snapshot_rows_unchanged_after_acl_repair",snapshot(target),captured)
    # Canonical verifier compares restored actual catalog + ACL fingerprints to
    # pinned ledger. A logical but differently fingerprinted dump is a failure.
    with db(target,"snapshot_owner") as conn:
        expect("restored_canonical_catalog",migrate(conn,expected_database=pg.DB)["applied"],[])
    # Isolated historical fixture checks precede mandatory quarantine; no
    # externally reachable service is created, at any point in the run.
    target_auth=sessions(target);target_q=queue(target);target_budget=budget(target);target_art=artifacts(target)
    expect("target_active_session_snapshot",target_auth.verify(active),l)
    expect("target_revoked_session_denied",target_auth.verify(revoked),None)
    expect("source_post_dump_token_revoked",auth.verify(active),None)
    expect("target_queue_replay",target_q.submit(l,"draft"),Submission.DUPLICATE)
    expect("target_unknown_no_claim",target_q.claim("Lale","Okur","uncertain","worker"),None)
    expect("target_unknown_no_retry",target_q.reconcile("Lale","Okur","uncertain",1,"not_sent"),False)
    expect("target_child_claim",target_q.claim("Lale","Okur","child","consumer",seconds=60),Lease(1))
    expect("target_stale_generation",target_q.finish("Lale","Okur","child","consumer",2,h("wrong")),False)
    expect("target_post_dump_job_absent",target_q.claim("Lale","Okur","post-dump","worker"),None)
    replay=target_budget.reserve(l,req,enabled=True)
    expect("target_budget_unknown_replay",(replay.reason,replay.state),("replay","UNKNOWN_EXTERNAL"))
    expect("target_budget_unknown_no_settle",target_budget.settle(l,req).reason,"unknown_blocked")
    with db(target,pg.ADMIN_USER) as conn:
        expect("target_hold_retained",conn.execute("""SELECT held FROM snapshot_v1.budget WHERE tenant_id='Lale'
                            AND kind='operating' AND currency='USD'""").fetchone()[0],25)
    expect("target_nonce_replay_denied",PostgresAuthorizationChallenges(factory(target,"oidc_challenge_runtime"),
        expected_database=pg.DB).claim(**args),None)
    expect("target_artifact_exact_receipt",target_art.read(consumer,ArtifactJob("Okur","child",1),"draft-receipt").digest,digest)
    expect("target_artifact_wrong_tenant",target_art.read(ArtifactActor("Çam","consumer","A03",True),
        ArtifactJob("Okur","child",1),"draft-receipt"),None)
    reader=PostgresSnapshotReader(factory(target,"snapshot_reader"),clock=lambda:1000)
    expect("target_snapshot_isolated",reader.handle(Principal("Lale","Okur",True),
        "GET","/v1/snapshots/yalnız/versions/1").status,404)
    # Exact direct ACL denials verify role enforcement after restore.
    for role,statement in (("session_resolver","SELECT * FROM snapshot_v1.customer_session"),
                           ("queue_reviewer","INSERT INTO snapshot_v1.queue_job DEFAULT VALUES"),
                           ("budget_runtime","UPDATE snapshot_v1.budget SET held=0"),
                           ("artifact_reader","DELETE FROM snapshot_v1.artifact_receipt"),
                           ("oidc_challenge_runtime","SELECT * FROM snapshot_v1.oidc_challenge")):
        with db(target,role) as conn:
            try:conn.execute(statement)
            except Exception as error:
                expect("restored_acl_"+role,getattr(error,"sqlstate",None),"42501");conn.rollback()
            else:raise AssertionError("restored_acl_"+role)
    # Security barrier before any simulated exposure. Historical tests above
    # intentionally prove the old point, not that that point is safe to serve.
    expect("prequarantine_queue_ready",target_q.ready(),True)
    queue_before={name:(count,digest) for name,count,digest in snapshot(target) if name in ("queue_job","queue_event")}
    with db(target,pg.ADMIN_USER) as conn:
        expect("target_prequarantine_cam_eligible",conn.execute("""SELECT state='PLANNED'
            AND deadline>statement_timestamp() AND predecessor IS NULL AND EXISTS(SELECT 1 FROM snapshot_v1.queue_grant g
            JOIN snapshot_v1.membership m USING(tenant_id,subject) WHERE g.tenant_id=j.tenant_id AND g.subject=j.subject
            AND g.active AND g.expires_at>statement_timestamp() AND m.active AND m.member_role='viewer')
            FROM snapshot_v1.queue_job j WHERE tenant_id='Çam' AND subject='Okur' AND request_key='draft'""").fetchone(),(True,))
        expect("target_prequarantine_live_lease",conn.execute("""SELECT state='RUNNING' AND generation=1 AND lease_owner='consumer'
            AND lease_until>statement_timestamp() FROM snapshot_v1.queue_job WHERE tenant_id='Lale' AND subject='Okur' AND request_key='child'""").fetchone(),(True,))
        expect("target_restored_pending_challenge",conn.execute("""SELECT
            redeemed_at IS NULL AND invalidated_at IS NULL FROM snapshot_v1.oidc_challenge
            WHERE state_digest=%s""",(_digest("state",pending.state),)).fetchone(),(True,))
        old_queue=conn.execute("SELECT count(*) FROM snapshot_v1.queue_event").fetchone()[0]
    operator=RecoveryQuarantine(factory(target,"recovery_operator"),expected_database=pg.DB)
    expect("target_quarantine_committed",operator.quarantine(),True)
    def recovery_audit():
        with db(target,"recovery_auditor") as conn:
            return conn.execute("""SELECT state,quarantined_at,revoked_sessions,invalidated_challenges
                FROM snapshot_v1.recovery_control WHERE singleton""").fetchone()
    quarantined=recovery_audit()
    expect("target_quarantine_audit",(quarantined[0],quarantined[1] is not None,quarantined[2],quarantined[3]),
           ("QUARANTINED",True,1,1))
    expect("target_quarantine_idempotent",operator.quarantine(),True)
    expect("target_quarantine_audit_unchanged",recovery_audit(),quarantined)
    expect("restored_active_token_revoked",target_auth.verify(active),None)
    expect("restored_old_revoked_token_denied",target_auth.verify(revoked),None)
    try:target_auth.issue(VerifiedIdentity("Lale","Okur",True))
    except SessionUnavailable:checks.append("target_new_session_denied")
    else:raise AssertionError("target_new_session_denied")
    target_store=PostgresAuthorizationChallenges(factory(target,"oidc_challenge_runtime"),expected_database=pg.DB)
    expect("restored_pending_challenge_denied",target_store.claim(**pending_args),None)
    expect("target_new_challenge_denied",target_store.begin(provider,binding),None)
    expect("target_queue_readiness_denied",target_q.ready(),False)
    expect("target_dispatch_denied",target_q.dispatch("Çam","Okur","worker"),())
    expect("target_inflight_finish_denied",target_q.finish("Lale","Okur","child","consumer",1,h("new")),False)
    try:target_q.submit(l,"quarantine-denial")
    except QueueStorageError:checks.append("target_new_job_denied")
    else:raise AssertionError("target_new_job_denied")
    with db(target,pg.ADMIN_USER) as conn:
        expect("target_no_active_sessions",conn.execute("SELECT count(*) FROM snapshot_v1.customer_session WHERE revoked_at IS NULL").fetchone()[0],0)
        expect("target_pending_invalidation_persisted",conn.execute("""SELECT invalidated_at IS NOT NULL
             FROM snapshot_v1.oidc_challenge WHERE state_digest=%s""",(_digest("state",pending.state),)).fetchone(),(True,))
        expect("target_no_queue_events_after_quarantine",conn.execute("SELECT count(*) FROM snapshot_v1.queue_event").fetchone()[0],old_queue)
        expect("target_unknown_hold_still_frozen",conn.execute("""SELECT held FROM snapshot_v1.budget
            WHERE tenant_id='Lale' AND kind='operating' AND currency='USD'""").fetchone()[0],25)
    expect("target_queue_rows_unchanged_after_quarantine",
           {name:(count,digest) for name,count,digest in snapshot(target) if name in ("queue_job","queue_event")},queue_before)
    with db(target,"snapshot_owner") as conn:
        expect("target_quarantined_canonical_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    expect("target_quarantined_catalog_exact",capture_catalog(target)[0],source_fp)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"checks":checks,"passed":len(checks),"failed":[],
        "snapshot":summary(captured),"dump_bytes":size,"dump_ms":dump_ms,"restore_ms":restore_ms,
        "distinct_fixture_clusters":True,"archive_removed":True,"synthetic_only":True},sort_keys=True))
if __name__=="__main__":main()
