"""Dormant exact four-role credential transition evidence; synthetic only.

Existing reviewed local peer helper exposes verifier hashes, not raw
verifiers; its SQL argv transport cannot carry password/verifier values.
A separately reviewed fixed private local transaction adapter is REQUIRED.
No credential read, generation, SQL mutation, grant, peer or host I/O is
enabled here. Never capture or reuse old plaintext. If exact restoration
cannot be established, retire the entire owned disposable scratch.
"""
from dataclasses import dataclass
from hashlib import sha256
import base64,json,re,secrets,hmac,os,stat,subprocess
from pathlib import Path
from hashlib import pbkdf2_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import AUTH_ROLES,AuthOnlyProjection,hex64,canonical

DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_AUTH_VERIFIER_CUSTODY_V1\0"
ROLES=tuple(sorted(AUTH_ROLES))
def need(ok):
    if ok is not True:raise ValueError("fresh auth role transition HOLD")
def digest(value):return sha256(value).hexdigest()
def gate():
    raise ValueError("fresh auth credential actual transaction HOLD")

def _scope(projection):
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and projection.roles==AUTH_ROLES)
    values=(projection.binding_sha,projection.phase1_commitment,projection.material_sha,projection.app_material_sha,projection.fresh_identity_sha,projection.native_policy_sha,projection.role_baseline_sha,projection.catalogue_sha)
    need(all(hex64(x) for x in values) and type(projection.expires_at) is int)
    return digest(canonical(dict(binding_sha=values[0],phase1_commitment=values[1],material_sha=values[2],app_material_sha=values[3],fresh_identity_sha=values[4],native_policy_sha=values[5],role_baseline_sha=values[6],catalogue_sha=values[7],expires_at=projection.expires_at)))

def _scram_verifier(value):
    # Format check only, no password recovery or derivation. Exact original
    # archived SCRAM string must survive byte-for-byte; never normalize it.
    need(type(value) is str and 0<len(value)<=256)
    m=re.fullmatch(r"SCRAM-SHA-256\$([1-9][0-9]{0,6}):([A-Za-z0-9+/=]{1,128})\$([A-Za-z0-9+/=]{1,64}):([A-Za-z0-9+/=]{1,64})",value)
    need(m is not None and 4096<=int(m[1])<=1000000)
    def dec(s):
        try:v=base64.b64decode(s,validate=True)
        except Exception:raise ValueError("fresh auth verifier format HOLD") from None
        need(base64.b64encode(v).decode("ascii")==s);return v
    need(16<=len(dec(m[2]))<=64 and len(dec(m[3]))==len(dec(m[4]))==32)
    return value

def _exact_verifier_hashes(values):
    need(type(values) is dict and set(values)==AUTH_ROLES)
    return tuple((role,digest(_scram_verifier(values[role]).encode("ascii"))) for role in ROLES)

@dataclass(frozen=True,slots=True,repr=False)
class RoleCredentialBaseline:
    scope_sha:str
    # Independently observed aggregate of all role flags/config, all role
    # membership and database/object ACL. Excludes only password bytes.
    role_flags_sha:str
    catalogue_sha:str
    # Independently observed aggregate of all NON-target role verifiers.
    # No individual non-target verifier or hash leaves the database observer.
    other_verifiers_sha:str
    target_verifier_hashes:tuple
    password_count:int
    network_clients:int
    execution_authorized:bool=False

def accept_baseline(projection,baseline):
    """Pure metadata predicate only; baseline must be independently read."""
    need(type(baseline) is RoleCredentialBaseline and baseline.execution_authorized is False and baseline.scope_sha==_scope(projection))
    need(all(hex64(x) for x in (baseline.role_flags_sha,baseline.catalogue_sha,baseline.other_verifiers_sha)) and baseline.catalogue_sha==projection.catalogue_sha)
    need(type(baseline.target_verifier_hashes) is tuple and len(baseline.target_verifier_hashes)==4 and tuple(x[0] for x in baseline.target_verifier_hashes)==ROLES)
    need(all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in baseline.target_verifier_hashes))
    need(type(baseline.password_count) is int and baseline.password_count==19 and type(baseline.network_clients) is int and baseline.network_clients==0)
    return baseline

def verify_transition(projection,original,current,*,fresh_target_hashes,restored):
    """Pure full restoration/transition comparison, never authority."""
    old=accept_baseline(projection,original);new=accept_baseline(projection,current)
    need(type(restored) is bool and type(fresh_target_hashes) is tuple and len(fresh_target_hashes)==4 and tuple(x[0] for x in fresh_target_hashes)==ROLES and all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in fresh_target_hashes))
    old_hashes={x[1] for x in old.target_verifier_hashes};fresh_hashes={x[1] for x in fresh_target_hashes}
    need(len(fresh_hashes)==4 and fresh_hashes.isdisjoint(old_hashes))
    need((new.role_flags_sha,new.catalogue_sha,new.other_verifiers_sha)==(old.role_flags_sha,old.catalogue_sha,old.other_verifiers_sha))
    need(new.target_verifier_hashes==(old.target_verifier_hashes if restored else fresh_target_hashes))
    return True

@dataclass(frozen=True,slots=True,repr=False)
class SealedVerifierFixture:
    # Opaque authenticated ciphertext, hash-only metadata. Encryption key
    # remains only in the exact future root process; not stored/exported here.
    scope_sha:str
    baseline_sha:str
    nonce:bytes
    ciphertext:bytes
    execution_authorized:bool=False

def _baseline_bytes(value):
    return canonical(dict(scope_sha=value.scope_sha,role_flags_sha=value.role_flags_sha,catalogue_sha=value.catalogue_sha,other_verifiers_sha=value.other_verifiers_sha,target_verifier_hashes=[list(x) for x in value.target_verifier_hashes],password_count=value.password_count,network_clients=value.network_clients,execution_authorized=False))

def seal_synthetic_fixture(projection,baseline,*,old_verifiers,key,nonce):
    """Pure synthetic fixture primitive; no file, database or actual reads."""
    old=accept_baseline(projection,baseline)
    need(type(key) is bytes and len(key)==32 and type(nonce) is bytes and len(nonce)==12)
    need(_exact_verifier_hashes(old_verifiers)==old.target_verifier_hashes)
    raw=canonical(old_verifiers);meta=_baseline_bytes(old)
    sealed=AESGCM(key).encrypt(nonce,raw,DOMAIN+meta)
    return SealedVerifierFixture(old.scope_sha,digest(meta),nonce,sealed)

def verify_sealed_synthetic_fixture(projection,baseline,fixture,*,key):
    """Authenticate exact sealed bytes and compare hashes, never return raw."""
    old=accept_baseline(projection,baseline);meta=_baseline_bytes(old)
    need(type(fixture) is SealedVerifierFixture and fixture.execution_authorized is False and (fixture.scope_sha,fixture.baseline_sha)==(old.scope_sha,digest(meta)))
    need(type(key) is bytes and len(key)==32 and type(fixture.nonce) is bytes and len(fixture.nonce)==12 and type(fixture.ciphertext) is bytes and 16<len(fixture.ciphertext)<=2048)
    try:raw=AESGCM(key).decrypt(fixture.nonce,fixture.ciphertext,DOMAIN+meta)
    except Exception:raise ValueError("fresh auth sealed fixture HOLD") from None
    def unique(pairs):
        out={}
        for k,v in pairs:need(k not in out);out[k]=v
        return out
    values=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(canonical(values)==raw and _exact_verifier_hashes(values)==old.target_verifier_hashes)
    del raw,values
    return True

SEED_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_AUTH_PRESEED_V1\0"

@dataclass(frozen=True,slots=True,repr=False)
class SyntheticRoleSetup:
    # Ephemeral generated fixture values for the original synthetic setup
    # ONLY, before source archive; caller must discard after old app bootstrap.
    roles:tuple
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class SyntheticPreseedCustody:
    scratch_token:str
    verifier_hashes:tuple
    nonce:bytes
    ciphertext:bytes
    execution_authorized:bool=False

def _seed_aad(token,hashes):
    need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    need(type(hashes) is tuple and len(hashes)==4 and all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in hashes) and tuple(x[0] for x in hashes)==ROLES and len({x[1] for x in hashes})==4)
    return SEED_DOMAIN+canonical(dict(scratch_token=token,verifier_hashes=[list(x) for x in hashes],fixture_only=True,execution_authorized=False))

def _generated_scram(password,salt):
    # Construct PostgreSQL SCRAM format from newly generated synthetic
    # fixture password only. Never accepts a database verifier/hash to crack.
    need(type(password) is str and re.fullmatch(r"[A-Za-z0-9_-]{64}",password) is not None and type(salt) is bytes and len(salt)==16)
    salted=pbkdf2_hmac("sha256",password.encode("ascii"),salt,4096)
    stored=sha256(hmac.new(salted,b"Client Key",sha256).digest()).digest()
    server=hmac.new(salted,b"Server Key",sha256).digest()
    b64=lambda raw:base64.b64encode(raw).decode("ascii")
    return _scram_verifier("SCRAM-SHA-256$4096:"+b64(salt)+"$"+b64(stored)+":"+b64(server))

def prepare_synthetic_preseed_fixture(*,scratch_token):
    """New in-memory synthetic seed only; no real input, DB or host access.

    Setup must install these precomputed verifier strings (not ask PG to
    generate a random salt from plaintext). Preserve only encrypted custody
    and the private in-memory key after old app bootstrap, discard setup
    passwords. Hash-only independent DB readback is mandatory before any
    source archive use and later before fresh-role transition. This function
    does not provision any role or establish authority.
    """
    need(type(scratch_token) is str and re.fullmatch(r"[a-f0-9]{12}",scratch_token) is not None)
    rows=[];seen_passwords=set();seen_salts=set();verifiers={}
    for role in ROLES:
        password=secrets.token_urlsafe(48);salt=secrets.token_bytes(16)
        need(password not in seen_passwords and salt not in seen_salts)
        seen_passwords.add(password);seen_salts.add(salt)
        verifier=_generated_scram(password,salt);rows.append((role,password,verifier));verifiers[role]=verifier
    hashes=_exact_verifier_hashes(verifiers);key=secrets.token_bytes(32);nonce=secrets.token_bytes(12)
    need(type(key) is bytes and len(key)==32 and type(nonce) is bytes and len(nonce)==12)
    encrypted=AESGCM(key).encrypt(nonce,canonical(verifiers),_seed_aad(scratch_token,hashes))
    # Key stays within exact future root fixture process; never log/export.
    # Setup object contains synthetic old password only until initial app is
    # bootstrapped; preseed custody stores only authenticated ciphertext.
    return SyntheticRoleSetup(tuple(rows)),SyntheticPreseedCustody(scratch_token,hashes,nonce,encrypted),key

def verify_preseeded_original(*,scratch_token,custody,key,actual_target_hashes):
    """Exact independently observed hash-only baseline comparison; no raw return."""
    need(type(custody) is SyntheticPreseedCustody and custody.execution_authorized is False and custody.scratch_token==scratch_token)
    need(type(key) is bytes and len(key)==32 and type(custody.nonce) is bytes and len(custody.nonce)==12 and type(custody.ciphertext) is bytes and 16<len(custody.ciphertext)<=2048)
    need(actual_target_hashes==custody.verifier_hashes)
    aad=_seed_aad(scratch_token,custody.verifier_hashes)
    try:raw=AESGCM(key).decrypt(custody.nonce,custody.ciphertext,aad)
    except Exception:raise ValueError("fresh auth preseed custody HOLD") from None
    values=json.loads(raw.decode("ascii"))
    need(canonical(values)==raw and _exact_verifier_hashes(values)==actual_target_hashes)
    del raw,values
    return True

# Exact prospective115 installer source topology (not runtime clone).
SEED_SOURCE_IMAGE="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
_SEED_LOCAL="current_user='smarton_admin' AND session_user='smarton_admin' AND current_database()='smarton' AND inet_client_addr() IS NULL AND current_setting('listen_addresses')='' AND current_setting('password_encryption')='scram-sha-256'"
_SEED_LOG=" AND ".join("current_setting('"+k+"')='"+v+"'" for k,v in (
    ("log_statement","none"),("log_min_error_statement","panic"),("log_parameter_max_length","0"),("log_parameter_max_length_on_error","0"),
    ("log_duration","off"),("log_min_duration_statement","-1"),("log_min_duration_sample","-1"),("log_transaction_sample_rate","0"),
    ("debug_print_parse","off"),("debug_print_rewritten","off"),("debug_print_plan","off"),("log_statement_stats","off"),("log_parser_stats","off"),("log_planner_stats","off"),("log_executor_stats","off"),
    ("shared_preload_libraries",""),("session_preload_libraries",""),("local_preload_libraries","")))
_SEED_NAMES=",".join("'"+r+"'" for r in ROLES)
_SEED_NO_CLIENTS="NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid())"
_SEED_PREDICATE=_SEED_LOCAL+" AND "+_SEED_LOG+" AND "+_SEED_NO_CLIENTS+" AND (SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)=19 AND (SELECT count(*) FROM pg_authid WHERE rolname IN ("+_SEED_NAMES+") AND rolcanlogin AND rolpassword IS NOT NULL AND has_database_privilege(oid,'smarton','CONNECT') AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit) AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=pg_authid.oid OR m.roleid=pg_authid.oid))=4 AND (SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal)=230 AND (SELECT count(*) FROM snapshot_v1.role_attempt_grant)=0 AND (SELECT count(*) FROM snapshot_v1.production_dispatch)=0 AND (SELECT count(*) FROM snapshot_v1.production_usage_receipt)=0"

def _seed_owned_source(*,s,root,project,db):
    from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports
    gate()
    need(os.geteuid()==0 and type(root) is type(Path()) and root.parent==Path("/tmp") and root.resolve()==root)
    need(type(project) is str and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}",project) is not None and re.fullmatch(re.escape(project)+r"-[a-z0-9_]{8}",root.name) is not None)
    need(s.work.parent==root and s.work.name==s.prefix=="smarton-product-business-"+s.token and re.fullmatch(r"[a-f0-9]{12}",s.token) is not None and s.work.resolve()==s.work)
    for p in (root,s.work):
        a=p.lstat();need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    need(s.reserved==[] and s.identity is None and not os.path.lexists(s.work/"source.tar"))
    need(type(db) is str and re.fullmatch(r"[a-f0-9]{64}",db) is not None)
    item=inspect_resource("container",db);need(item is not None and item["Id"]==db and item["State"]["Running"] is True)
    labels=item["Config"]["Labels"]
    need((labels["com.docker.compose.project"],labels["com.docker.compose.service"],item["Config"]["Image"])==(project,"prospective-business-db",SEED_SOURCE_IMAGE))
    need(item["HostConfig"]["NetworkMode"]=="none" and not item["HostConfig"]["PortBindings"] and set(item["NetworkSettings"]["Networks"])<= {"none"});no_ports(item)
    mounts=item["Mounts"];need(len(mounts)==2 and all(x["Type"]=="volume" and x["RW"] is True for x in mounts))
    need({(x["Name"],x["Destination"]) for x in mounts}=={(project+"_prospective115-business-data","/var/lib/postgresql/data"),(project+"_prospective115-local-peer","/var/run/postgresql")})
    return True

def _seed_psql_args(db):
    need(type(db) is str and re.fullmatch(r"[a-f0-9]{64}",db) is not None)
    # Fixed local postgres OS peer only. Never interpolate SQL into argv.
    return ["docker","exec","-i","-u","postgres",db,"psql","-XAtwq","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-f","-"]

def _seed_readback(*,s,root,project,db):
    from tests.deploy.current115_product_test_continued_host import catalogue_query
    gate();need(_seed_owned_source(s=s,root=root,project=project,db=db) is True)
    # All verifier values remain in PG: only target SHA and non-target
    # aggregate SHA leave this exact source-local read-only transaction.
    query="BEGIN READ ONLY; SELECT json_build_object('quiet',("+_SEED_PREDICATE+"),'count',(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL),'target',(SELECT json_agg(json_build_array(rolname,encode(sha256(convert_to(rolpassword,'UTF8')),'hex')) ORDER BY rolname) FROM pg_authid WHERE rolname IN ("+_SEED_NAMES+")),'others',(SELECT encode(sha256(convert_to(string_agg(rolname||'|'||coalesce(encode(sha256(convert_to(rolpassword,'UTF8')),'hex'),'-'),E'\\n' ORDER BY rolname),'UTF8')),'hex') FROM pg_authid WHERE rolname NOT IN ("+_SEED_NAMES+")),'flags',(SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(a.rolname,a.rolsuper,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolcanlogin,a.rolreplication,a.rolbypassrls,a.rolconnlimit,a.rolvaliduntil,r.rolconfig) ORDER BY a.rolname)::text,'UTF8')),'hex') FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid),'catalogue',("+catalogue_query()+")); ROLLBACK;\n"
    r=subprocess.run(_seed_psql_args(db),input=query.encode("ascii"),capture_output=True,timeout=8)
    need(r.returncode==0 and len(r.stdout)<=4096)
    try:v=json.loads(r.stdout.decode("ascii"))
    except Exception:raise ValueError("fresh auth seed readback HOLD") from None
    need(type(v) is dict and set(v)=={"quiet","count","target","others","flags","catalogue"} and v["quiet"] is True and type(v["count"]) is int and v["count"]==19)
    need(all(hex64(v[k]) for k in ("others","flags","catalogue")) and type(v["target"]) is list and len(v["target"])==4 and all(type(x) is list and len(x)==2 and hex64(x[1]) for x in v["target"]) and tuple(x[0] for x in v["target"])==ROLES)
    return tuple(tuple(x) for x in v["target"]),v["others"],v["flags"],v["catalogue"]

def _seed_apply(*,s,root,project,db,setup):
    gate();need(_seed_owned_source(s=s,root=root,project=project,db=db) is True)
    need(type(setup) is SyntheticRoleSetup and setup.execution_authorized is False and type(setup.roles) is tuple and len(setup.roles)==4 and all(type(x) is tuple and len(x)==3 for x in setup.roles) and tuple(x[0] for x in setup.roles)==ROLES)
    # No role names or SQL from a caller; fixed roles and only newly
    # generated SCRAM literals constrained by exact format.
    statements=[];comparisons=[]
    for role,password,verifier in setup.roles:
        value=_scram_verifier(verifier);need(type(password) is str and re.fullmatch(r"[A-Za-z0-9_-]{64}",password) is not None)
        # Generated precomputed verifier must match its synthetic setup password.
        raw_salt=value.split(chr(36))[1].split(":")[1]
        need(_generated_scram(password,base64.b64decode(raw_salt,validate=True))==value)
        statements.append("ALTER ROLE "+role+" PASSWORD '"+value+"';")
        comparisons.append("(SELECT encode(sha256(convert_to(rolpassword,'UTF8')),'hex') FROM pg_authid WHERE rolname='"+role+"')='"+digest(value.encode("ascii"))+"'")
    script="BEGIN; DO $$ BEGIN IF NOT ("+_SEED_PREDICATE+") THEN RAISE EXCEPTION 'fixture preseed HOLD'; END IF; END $$;\n"+"\n".join(statements)+"\nDO $$ BEGIN IF NOT ("+_SEED_PREDICATE+" AND "+" AND ".join(comparisons)+") THEN RAISE EXCEPTION 'fixture preseed readback HOLD'; END IF; END $$; COMMIT; SELECT 'SEED_OK';\n"
    # Never echo argv/scripts, stdout/stderr or database exception details.
    r=subprocess.run(_seed_psql_args(db),input=script.encode("ascii"),capture_output=True,timeout=8)
    need(r.returncode==0 and r.stdout==b"SEED_OK\n")
    return True

def _seed_marker(work,db,custody):
    gate()
    from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import _protected_dir,_directory_identity
    need(type(custody) is SyntheticPreseedCustody and custody.execution_authorized is False)
    name="fresh-auth-preseed-once"
    raw=canonical(dict(purpose="SMARTON_FRESH_AUTH_PRESEED_ONCE_V1",source_id=db,scratch_token=custody.scratch_token,verifier_hashes=[list(x) for x in custody.verifier_hashes],execution_authorized=False))
    d=_protected_dir(work,0,0,0o700)
    try:
        before=_directory_identity(d,work,0,0,0o700)
        # Creation legitimately changes directory timestamps/size. Require
        # same exact directory inode, owner, mode, and named protected path.
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=d)
        try:
            a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
            need(os.write(fd,raw)==len(raw));os.fsync(fd)
            b=os.fstat(fd);named=os.stat(name,dir_fd=d,follow_symlinks=False)
            need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)==(named.st_dev,named.st_ino) and b.st_size==named.st_size==len(raw) and (named.st_uid,named.st_gid,stat.S_IMODE(named.st_mode),named.st_nlink)==(0,0,0o400,1))
        finally:os.close(fd)
        # Durable one-shot marker before any source mutation.
        os.fsync(d)
        need(_directory_identity(d,work,0,0,0o700)[:5]==before[:5])
    finally:os.close(d)
    return True

def seed_original_synthetic_auth_roles(*,s,root,project,db,creds):
    """Only new exact disposable source before archive and old app bootstrap.
    Default installer harness unchanged. Future expanded callback owns this
    invocation after the terminal 115 checks and before stopping/archiving.
    """
    gate()
    need(_seed_owned_source(s=s,root=root,project=project,db=db) is True)
    need(type(creds) is dict and set(creds)=={"version","clusterNonce","passwords"} and creds["version"]==1 and type(creds["passwords"]) is dict and len(creds["passwords"])==19 and AUTH_ROLES.issubset(creds["passwords"]))
    old=_seed_readback(s=s,root=root,project=project,db=db);setup,custody,key=prepare_synthetic_preseed_fixture(scratch_token=s.token)
    need(set(x[1] for x in old[0]).isdisjoint(x[1] for x in custody.verifier_hashes))
    need(_seed_marker(s.work,db,custody) is True)
    try:
        need(_seed_owned_source(s=s,root=root,project=project,db=db) is True)
        need(_seed_readback(s=s,root=root,project=project,db=db)==old)
        need(_seed_apply(s=s,root=root,project=project,db=db,setup=setup) is True)
        after=_seed_readback(s=s,root=root,project=project,db=db)
        need(after[1:]==old[1:] and verify_preseeded_original(scratch_token=s.token,custody=custody,key=key,actual_target_hashes=after[0]) is True)
        need(_seed_owned_source(s=s,root=root,project=project,db=db) is True)
        # Update only the exact four generated synthetic old app passwords
        # after independently observed exact source baseline. Never read the
        # original four old values or recover pre-existing DB verifier bytes.
        for role,password,_ in setup.roles:creds["passwords"][role]=password
        del setup
        return custody,key
    except BaseException:raise RuntimeError("fresh auth original seed HOLD; retire whole disposable source and do not archive") from None

# Same fixed quiet predicates on the original isolated business runtime.
# Runtime may listen on its private address; no actual network client or
# second local admin connection is permitted during credential transition.
_RUNTIME_PREDICATE=_SEED_PREDICATE.replace(" AND current_setting('listen_addresses')=''","").replace(" AND (SELECT count(*) FROM snapshot_v1.role_attempt_grant)=0","")

def _runtime_role_guard(*,s,binding,scratch,runtime,projection,approval_sha,work_fd,lock_fd):
    from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import _fresh_lock,_assert_owned_no_peer
    from tests.deploy.current115_product_test_business_scratch import read_only,literal
    gate()
    lock=_fresh_lock(s=s,work_fd=work_fd,lock_fd=lock_fd,binding=binding,approval_sha=approval_sha);need(type(lock) is tuple and len(lock)==2)
    need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=projection) is True)
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and projection.binding_sha==binding.digest)
    b=binding.record();q="SELECT count(*) FROM snapshot_v1.customer_session WHERE tenant_id="+literal(b["tenant"])+" AND subject="+literal(b["actors"]["customer_subject"])+" AND revoked_at IS NULL"
    need(read_only(runtime,q)=="0")
    return scratch["target_container_id"]

def _runtime_role_readback(*,context):
    gate()
    from tests.deploy.current115_product_test_continued_host import catalogue_query
    db=_runtime_role_guard(**context);p=context["projection"]
    query="BEGIN READ ONLY; SELECT json_build_object('quiet',("+_RUNTIME_PREDICATE+"),'count',(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL),'target',(SELECT json_agg(json_build_array(rolname,encode(sha256(convert_to(rolpassword,'UTF8')),'hex')) ORDER BY rolname) FROM pg_authid WHERE rolname IN ("+_SEED_NAMES+")),'others',(SELECT encode(sha256(convert_to(string_agg(rolname||'|'||coalesce(encode(sha256(convert_to(rolpassword,'UTF8')),'hex'),'-'),E'\\n' ORDER BY rolname),'UTF8')),'hex') FROM pg_authid WHERE rolname NOT IN ("+_SEED_NAMES+")),'flags',(SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(a.rolname,a.rolsuper,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolcanlogin,a.rolreplication,a.rolbypassrls,a.rolconnlimit,a.rolvaliduntil,r.rolconfig) ORDER BY a.rolname)::text,'UTF8')),'hex') FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid),'catalogue',("+catalogue_query()+")); ROLLBACK;\n"
    result=subprocess.run(_seed_psql_args(db),input=query.encode("ascii"),capture_output=True,timeout=8)
    need(result.returncode==0 and len(result.stdout)<=4096)
    try:v=json.loads(result.stdout.decode("ascii"))
    except Exception:raise ValueError("fresh auth runtime role readback HOLD") from None
    need(type(v) is dict and set(v)=={"quiet","count","target","others","flags","catalogue"} and v["quiet"] is True and v["count"]==19 and type(v["target"]) is list)
    target=tuple(tuple(x) for x in v["target"])
    return accept_baseline(p,RoleCredentialBaseline(_scope(p),v["flags"],v["catalogue"],v["others"],target,19,0))

def _runtime_role_apply(*,context,values,expected_before,expected_after):
    # Private fixed transaction; only generated fresh verifier strings or
    # authenticated original synthetic preseed ciphertext may reach this.
    gate();db=_runtime_role_guard(**context)
    need(_exact_verifier_hashes(values)==expected_after)
    need(_runtime_role_readback(context=context).target_verifier_hashes==expected_before)
    checks=lambda hashes:" AND ".join("(SELECT encode(sha256(convert_to(rolpassword,'UTF8')),'hex') FROM pg_authid WHERE rolname='"+r+"')='"+h+"'" for r,h in hashes)
    need(tuple(r for r,_ in expected_before)==ROLES and all(hex64(h) for _,h in expected_before))
    statements=tuple("ALTER ROLE "+r+" PASSWORD '"+_scram_verifier(values[r])+"';" for r in ROLES)
    script="BEGIN; DO $$ BEGIN IF NOT ("+_RUNTIME_PREDICATE+" AND "+checks(expected_before)+") THEN RAISE EXCEPTION 'fixture role HOLD'; END IF; END $$;\n"+"\n".join(statements)+"\nDO $$ BEGIN IF NOT ("+_RUNTIME_PREDICATE+" AND "+checks(expected_after)+") THEN RAISE EXCEPTION 'fixture role readback HOLD'; END IF; END $$; COMMIT; SELECT 'ROLE_OK';\n"
    r=subprocess.run(_seed_psql_args(db),input=script.encode("ascii"),capture_output=True,timeout=8)
    need(r.returncode==0 and r.stdout==b"ROLE_OK\n")
    return True

def _fresh_generated_values(*,context):
    from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import _protected_dir,_stable_material_file,_inventory
    gate();_runtime_role_guard(**context)
    p=context["projection"];root=context["s"].work/"fresh-customer-auth"
    fd=_protected_dir(root,0,65534,0o750)
    try:
        names={"role-material.json","db-ca.pem"}|{r+suffix for r in ROLES for suffix in (".crt",".key",".password")}
        before=_inventory(fd,root,0,65534,0o750,names)
        raw=_stable_material_file(fd,"role-material.json",16384,0,65534,0o440)
        need(digest(raw)==p.material_sha)
        m=json.loads(raw.decode("ascii"));need(canonical(m)==raw and set(m["roles"])==AUTH_ROLES)
        values={};salts=set()
        for role in ROLES:
            password=_stable_material_file(fd,role+".password",120,65534,65534,0o400)
            need(digest(password)==m["roles"][role]["password_sha"] and re.fullmatch(rb"[A-Za-z0-9_-]{64}",password) is not None)
            salt=secrets.token_bytes(16);need(salt not in salts);salts.add(salt)
            values[role]=_generated_scram(password.decode("ascii"),salt)
            del password
        need(_inventory(fd,root,0,65534,0o750,names)==before)
        return values
    finally:os.close(fd)

def install_fresh_auth_role_credentials(*,context,preseed_custody,preseed_key):
    """Future exact expanded parent only; no existing verifier extraction."""
    gate();_runtime_role_guard(**context);p=context["projection"]
    old=_runtime_role_readback(context=context)
    need(verify_preseeded_original(scratch_token=context["s"].token,custody=preseed_custody,key=preseed_key,actual_target_hashes=old.target_verifier_hashes) is True)
    values=_fresh_generated_values(context=context);fresh=_exact_verifier_hashes(values)
    need(len({h for _,h in fresh})==4 and {h for _,h in fresh}.isdisjoint(h for _,h in old.target_verifier_hashes))
    try:
        need(_runtime_role_apply(context=context,values=values,expected_before=old.target_verifier_hashes,expected_after=fresh) is True)
        observed=_runtime_role_readback(context=context)
        need(verify_transition(p,old,observed,fresh_target_hashes=fresh,restored=False) is True)
        return old,observed,fresh
    except BaseException:raise RuntimeError("fresh auth role transition HOLD; retire whole isolated scratch") from None
    finally:del values

def _require_exact_fresh_auth_cleanup(*,context):
    """Separate future independent reaped-browser/app revocation proof.
    No caller boolean, typed metadata, zero clients or absent peer alone
    establishes this. Until exact private browser child/identity/session
    retirement observer is reviewed, no runtime read/write/restore may occur.
    Early install failure therefore retires whole disposable scratch.
    """
    raise ValueError("fresh auth exact cleanup proof HOLD")

def restore_fresh_auth_role_credentials(*,context,preseed_custody,preseed_key,original,fresh_target_hashes):
    """Only generated pre-archive synthetic verifier custody, never DB raw."""
    gate();_require_exact_fresh_auth_cleanup(context=context)
    _runtime_role_guard(**context);p=context["projection"]
    current=_runtime_role_readback(context=context)
    need(verify_transition(p,original,current,fresh_target_hashes=fresh_target_hashes,restored=False) is True)
    need(verify_preseeded_original(scratch_token=context["s"].token,custody=preseed_custody,key=preseed_key,actual_target_hashes=original.target_verifier_hashes) is True)
    raw=AESGCM(preseed_key).decrypt(preseed_custody.nonce,preseed_custody.ciphertext,_seed_aad(context["s"].token,original.target_verifier_hashes))
    values=json.loads(raw.decode("ascii"));need(canonical(values)==raw and _exact_verifier_hashes(values)==original.target_verifier_hashes)
    try:
        need(_runtime_role_apply(context=context,values=values,expected_before=fresh_target_hashes,expected_after=original.target_verifier_hashes) is True)
        restored=_runtime_role_readback(context=context)
        need(verify_transition(p,original,restored,fresh_target_hashes=fresh_target_hashes,restored=True) is True)
        return restored
    except BaseException:raise RuntimeError("fresh auth role restoration HOLD; retire whole isolated scratch") from None
    finally:del raw,values
