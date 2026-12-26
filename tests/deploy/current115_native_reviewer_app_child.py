"""Future dedicated NONROOT reviewer fixture child; no role or root DB access.

Requires independently reviewed source/profile and protected synthetic config.
Current revision cannot start (empty reviewed pin list). Root supervisor
starts initial auth before fresh A01 claim, then writes exact approved bind
projection+digest from actual shared registered scope and current owner/
challenge. Child only uses dedicated reviewer mTLS NEW RPCs through the
existing exact store/repository, no root peer, transport, worker or key.
"""
from hashlib import sha1,sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
import json,os,re,stat,threading,time
import psycopg
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_metadata_reviewer_native_identity import ReviewerBinding,ISSUER
from internal.runtime.current115_metadata_reviewer_identity import native_policy_commitment
from internal.runtime.current115_metadata_ui_store_repository import PostgresMetadataActionStore
from internal.runtime.current115_metadata_review_action import MetadataReviewActionService
from internal.runtime.current115_metadata_application_repository import MetadataReviewerRepository,REVIEW_ROLE
from internal.runtime.current115_metadata_review_ui import NativeMetadataReviewUI
from internal.runtime.current115_metadata_reviewer_fixture_http import (
    FixtureAuthTransactions,FixtureCodeExchange,ReviewerFixtureHTTP,read_root_bound_projection,serve_fixture,require_reviewed_listener,
)

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_CHILD_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)
APP_UID=1365;APP_GID=1365
CONFIG_ROOT=Path("/run/smarton-reviewer-app")
BIND_ROOT=Path("/run/smarton-reviewer-bind")
STATE_ROOT=Path("/run/smarton-reviewer-state")
DBHOST="smarton-customer-db.railway.internal"
CONFIG_FIELDS=frozenset(("purpose","fixture_only","issuer_approval_sha","native_approval_sha","native_request_sha","binding","keys_pem","identity_policy_sha","issuer_ip","ui_ip","ui_cidr","db_ip","db_cidr","db_client_dn","db_issuer_dn","issuer_ca_sha","issuer_cert_sha","ui_cert_sha","db_ca_sha","db_client_cert_sha","operator_until"))
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("reviewer fixture child HOLD")
def sha(raw):return sha256(raw).hexdigest()
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def private(ip,cidr):
    ip=IPv4Address(ip);n=IPv4Network(cidr,strict=True)
    need(ip in n and ip not in (n.network_address,n.broadcast_address) and any(n.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")));return ip
def guard():
    need((os.geteuid(),os.getegid())==(APP_UID,APP_GID) and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_CHILD_PINS))
    for path,want in REVIEWED_CHILD_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    require_reviewed_listener()
def read(name,limit):
    d=CONFIG_ROOT.lstat();need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,APP_GID,0o750))
    need(re.fullmatch(r"[a-z0-9.-]+",name) is not None and ".." not in name)
    fd=os.open(CONFIG_ROOT/name,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,APP_GID,0o440,1) and 0<a.st_size<=limit)
        raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
        ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(raw)==a.st_size and ident(a)==ident(b));return raw
    finally:os.close(fd)
def parse_config(raw,expected_sha):
    def pairs(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    need(type(raw) is bytes and hex64(expected_sha) and sha(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==CONFIG_FIELDS and raw==(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii"))
    need(v["purpose"]=="SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_CHILD_FIXTURE_V1" and v["fixture_only"] is True)
    need(all(hex64(v[x]) for x in ("issuer_approval_sha","native_approval_sha","native_request_sha","identity_policy_sha","issuer_ca_sha","issuer_cert_sha","ui_cert_sha","db_ca_sha","db_client_cert_sha")))
    need(private(v["issuer_ip"],v["ui_cidr"])!=private(v["ui_ip"],v["ui_cidr"]) and not IPv4Network(v["ui_cidr"]).overlaps(IPv4Network(v["db_cidr"])))
    private(v["db_ip"],v["db_cidr"])
    need(v["db_client_dn"] in ("CN="+REVIEW_ROLE,"/CN="+REVIEW_ROLE) and type(v["db_issuer_dn"]) is str and 0<len(v["db_issuer_dn"])<=512 and all(32<=ord(c)<127 for c in v["db_issuer_dn"]))
    need(type(v["operator_until"]) is int and time.time()<v["operator_until"]<=time.time()+1800)
    binding=ReviewerBinding(**v["binding"])
    need(type(v["keys_pem"]) is dict and 1<=len(v["keys_pem"])<=16)
    keys={name:load_pem_public_key(p.encode("ascii")) for name,p in v["keys_pem"].items()}
    need(all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(key,RSAPublicKey) and key.key_size>=2048 for k,key in keys.items()))
    need(native_policy_commitment(binding=binding,keys=keys)==v["identity_policy_sha"])
    return v,binding,keys
def main():
    guard()
    raw=read("app-config.json",32768);v,binding,keys=parse_config(raw,os.getenv("SMARTON_REVIEWER_CHILD_CONFIG_SHA256"))
    for file,field in (("issuer-ca.pem","issuer_ca_sha"),("issuer-cert.pem","issuer_cert_sha"),("ui-cert.pem","ui_cert_sha"),("review-db-ca.pem","db_ca_sha"),("review-db-client.pem","db_client_cert_sha")):
        need(sha(read(file,65536))==v[field])
    for file in ("ui-key.pem","review-db-client.key"):read(file,65536) # protected mode/size only, no logging
    nonce=read("server-nonce",128).decode("ascii");need(re.fullmatch(r"[A-Za-z0-9_-]{43}",nonce) is not None)
    secret=read("issuer-client-secret",128).decode("ascii")
    need(re.fullmatch(r"[A-Za-z0-9_-]{43,120}",secret) is not None)
    db_password=read("review-db-password",128).decode("ascii");need(re.fullmatch(r"[A-Za-z0-9_-]{43,120}",db_password) is not None)
    # Dedicated service cert/key/role only, no ambient DSN or root connection.
    def connections():
        return psycopg.connect(host=DBHOST,hostaddr=v["db_ip"],port=5432,dbname="smarton",user=REVIEW_ROLE,password=db_password,sslmode="verify-full",
            sslrootcert=str(CONFIG_ROOT/"review-db-ca.pem"),sslcert=str(CONFIG_ROOT/"review-db-client.pem"),sslkey=str(CONFIG_ROOT/"review-db-client.key"),connect_timeout=3,application_name="smarton-reviewer-fixture")
    kwargs=dict(expected_server=IPv4Address(v["db_ip"]),client_dn=v["db_client_dn"],issuer_dn=v["db_issuer_dn"],enabled=True)
    store=PostgresMetadataActionStore(connections,**kwargs);actions=MetadataReviewActionService(store)
    repo=MetadataReviewerRepository(connections,actions,**kwargs,issuer=ISSUER,keys=keys,bindings={binding.external_sub:SubjectBinding(binding.tenant,binding.reviewer_actor)},mfa_acr={"2"},native_binding=binding)
    ui=NativeMetadataReviewUI(repo,enabled=True)
    tx=FixtureAuthTransactions(STATE_ROOT/"auth.sqlite")
    exchange=FixtureCodeExchange(issuer_ip=v["issuer_ip"],issuer_cidr=v["ui_cidr"],ca_pem=read("issuer-ca.pem",65536),issuer_cert_pem=read("issuer-cert.pem",65536),expected_ca_sha=v["issuer_ca_sha"],expected_cert_sha=v["issuer_cert_sha"],client_secret=secret)
    app=ReviewerFixtureHTTP(binding=binding,keys=keys,transactions=tx,exchange=exchange,operator_until=v["operator_until"],server_nonce=nonce)
    # Preclaim initial auth allowed. Only root-protected one-shot bind
    # projection appears after actual signed registered scope and
    # owner/challenge. No root socket, generic IPC or root DB access.
    def wait_bind():
        try:
            bind=BIND_ROOT/"registered-review-bind.json";digest=BIND_ROOT/"registered-review-bind.sha256"
            while time.time()<v["operator_until"]:
                if bind.exists() and digest.exists():
                    projection=read_root_bound_projection(bind,digest_path=digest,expected_gid=APP_GID)
                    need(projection.witness.identity_policy_sha==v["identity_policy_sha"] and projection.witness.nonce_sha==sha(nonce.encode("ascii")))
                    app.bind_current_scope(projection=projection,ui=ui)
                    print("REVIEWER_CHILD_ACTUAL_REGISTERED_SCOPE_BOUND",flush=True);return
                time.sleep(.05)
        except Exception:pass
        print("REVIEWER_CHILD_BIND_HOLD",flush=True)
    threading.Thread(target=wait_bind,daemon=True).start()
    serve_fixture(app,bind_ip=v["ui_ip"],ui_cidr=v["ui_cidr"],cert_path=CONFIG_ROOT/"ui-cert.pem",key_path=CONFIG_ROOT/"ui-key.pem",expected_ui_cert_sha=v["ui_cert_sha"])
if __name__=="__main__":
    try:main()
    except Exception:
        print("REVIEWER_CHILD_HOLD",flush=True);raise SystemExit(78)
