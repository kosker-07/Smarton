"""Validate nonsecret release inputs before Compose starts."""
import os
import re
from pathlib import Path
from roles import OWNER, CANONICAL, RUNTIME
import json
import stat

GA4 = ("smarton-ga4-binding.json","smarton-ga4-observation-dsn","smarton-ga4-service-account.json")
OPERATOR = ("smarton-oidc-policy.json","owner-approved-binding.json","smarton-onboarding-dsn")

def exact_protected_folder(folder,names):
    if not folder.is_absolute() or folder.resolve(strict=True)!=folder or folder.is_symlink():
        raise ValueError("absolute unsymlinked protected directory required")
    st=folder.stat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o550 or set(x.name for x in folder.iterdir())!=set(names):
        raise ValueError("protected directory or file inventory")
    for name in names:
        f=folder/name
        st=f.lstat()
        limit=(131072 if name=="smarton-oidc-policy.json" else 65536 if name=="smarton-provider-authorization" else 4096 if name.endswith("-dsn") or name=="owner-approved-binding.json" else 16384)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o440 or not 0<st.st_size<=limit:
            raise ValueError("protected file permissions")

PROFILE_READER='smarton-profile-reader-password'
PROFILE_WRITERS=('smarton-profile-writer-password','smarton-profile-approver-password')
def validate_profile_inputs(root,environ,identity_enable):
    enabled=environ.get('SMARTON_PROFILE_ENABLE','0')
    operator=environ.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')
    if enabled not in ('0','1') or operator not in ('0','1') or enabled==operator=='1' or (enabled=='1' and identity_enable!='1'):
        raise ValueError('isolated explicit profile mode required')
    def verify(folder,names):
        try:
            exact_protected_folder(folder,names)
            if any(not 32<=(folder/name).lstat().st_size<=1025 for name in names):raise ValueError('profile role secret size')
        except OSError:
            raise ValueError('profile protected files unavailable') from None
    if enabled=='1' or operator=='1':
        verify(root/'profile'/'customer',(PROFILE_READER,))
    if operator=='1':
        verify(root/'profile'/'operator',PROFILE_WRITERS)
        try:admin=(root/'db-admin-password').lstat()
        except OSError:raise ValueError('profile admin secret unavailable') from None
        if not stat.S_ISREG(admin.st_mode) or (admin.st_uid,admin.st_gid,stat.S_IMODE(admin.st_mode)) not in ((65534,65534,0o400),(0,65534,0o440)) or not 32<=admin.st_size<=1025:
            raise ValueError('profile admin secret permissions')

GA4_CUSTOMER_READER='smarton-ga4-customer-reader-password'
def validate_ga4_customer_inputs(root,environ,identity_enable):
    enabled=environ.get('SMARTON_GA4_CUSTOMER_ENABLE','0')
    operator=environ.get('SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','0')
    approved=environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','0')
    profile=environ.get('SMARTON_PROFILE_ENABLE','0')
    if (enabled not in ('0','1') or operator not in ('0','1') or enabled==operator=='1' or
        approved!=enabled or (enabled=='1' and (identity_enable!='1' or profile!='1')) or
        (operator=='1' and (profile!='0' or environ.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')!='0'))):
        raise ValueError('isolated GA4 customer mode required')
    if enabled=='1' or operator=='1':
        folder=root/'ga4-customer'
        try:
            exact_protected_folder(folder,(GA4_CUSTOMER_READER,))
            if not 32<=(folder/GA4_CUSTOMER_READER).lstat().st_size<=1025:raise ValueError('GA4 customer secret size')
        except OSError:raise ValueError('GA4 customer role file unavailable') from None
    if operator=='1':
        admin=(root/'db-admin-password').lstat()
        if not stat.S_ISREG(admin.st_mode) or (admin.st_uid,admin.st_gid,stat.S_IMODE(admin.st_mode)) not in ((65534,65534,0o400),(0,65534,0o440)) or not 32<=admin.st_size<=1025:
            raise ValueError('GA4 operator admin secret permissions')

A13_CUSTOMER_READER='smarton-a13-customer-reader-password'
A13_OPERATOR_WRITERS=('smarton-a13-projection-writer-password','smarton-a13-promotion-writer-password')
def validate_a13_inputs(root,environ,identity_enable):
    enabled=environ.get('SMARTON_A13_CUSTOMER_ENABLE','0')
    operator=environ.get('SMARTON_A13_CUSTOMER_OPERATOR_ENABLE','0')
    approved=environ.get('SMARTON_A13_CUSTOMER_READ_AUTHORIZED','0')
    source=environ.get('SMARTON_A13_SOURCE_ENABLE','0')
    source_op=environ.get('SMARTON_A13_SOURCE_OPERATOR_ENABLE','0')
    if (source not in ('0','1') or source_op not in ('0','1') or (source=='1' and enabled!='1')
        or (source_op=='1' and (enabled!='0' or operator!='0' or source!='0' or identity_enable!='0' or
            any(environ.get(k,'0')!='0' for k in ('SMARTON_PROFILE_OPERATOR_ENABLE','SMARTON_PROFILE_ENABLE','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED'))))):
        raise ValueError('isolated A13 source mode required')
    if (enabled not in ('0','1') or operator not in ('0','1') or approved!=enabled or enabled==operator=='1'
        or (enabled=='1' and (identity_enable!='1' or environ.get('SMARTON_GA4_CUSTOMER_ENABLE')!='1' or environ.get('SMARTON_PROFILE_ENABLE')!='1'))
        or (operator=='1' and any(environ.get(k,'0')!='0' for k in ('SMARTON_PROFILE_OPERATOR_ENABLE','SMARTON_PROFILE_ENABLE','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED')))):
        raise ValueError('isolated A13 mode required')
    def verify(folder,names):
        try:
            exact_protected_folder(folder,names)
            if any(not 32<=(folder/name).lstat().st_size<=1025 for name in names):raise ValueError('A13 role secret size')
        except OSError:raise ValueError('A13 role files unavailable') from None
    if enabled=='1' or operator=='1':
        verify(root/'a13'/'customer',(A13_CUSTOMER_READER,))
    if operator=='1':
        verify(root/'a13'/'operator',A13_OPERATOR_WRITERS)
    if operator=='1' or source_op=='1':
        try:admin=(root/'db-admin-password').lstat()
        except OSError:raise ValueError('A13 admin unavailable') from None
        if not stat.S_ISREG(admin.st_mode) or (admin.st_uid,admin.st_gid,stat.S_IMODE(admin.st_mode)) not in ((65534,65534,0o400),(0,65534,0o440)) or not 32<=admin.st_size<=1025:
            raise ValueError('A13 admin secret permissions')


def validate_a13_collection_modes(p,environ,mode,delivery):
    recollect=environ.get("SMARTON_A13_RECOLLECT_ENABLE","0")
    collect=environ.get("SMARTON_A13_PROJECTION_COLLECT_ENABLE","0")
    if recollect not in ("0","authorized") or collect not in ("0","authorized"):
        raise ValueError("explicit A13 collection mode required")
    if recollect=="authorized":
        if (collect!="0" or environ.get("SMARTON_WORKER_ENABLE")=="authorized" or
            environ.get("SMARTON_A13_CUSTOMER_ENABLE")!="1" or environ.get("SMARTON_A13_CUSTOMER_READ_AUTHORIZED")!="1" or environ.get("SMARTON_A13_SOURCE_ENABLE")!="1"):
            raise ValueError("A13 re-collection requires isolated accepted schema")
        exact_protected_folder(p/"a13"/"recollect",("smarton-a13-collection-plan.json",))
        dsn=p/"delivery"/"worker"/"smarton-a13-projection-writer-dsn"
        st=dsn.lstat()
        if dsn.resolve(strict=True)!=dsn or not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o440 or not 0<st.st_size<=4096:
            raise ValueError("A13 projection DSN unavailable")
    if collect=="authorized" and environ.get("SMARTON_WORKER_ENABLE")!="authorized":
        raise ValueError("A13 worker collection scope")
    if environ.get("SMARTON_WORKER_ENABLE")=="authorized":
        if collect!="authorized" or mode!="customer_api_key" or delivery!="1" or environ.get("SMARTON_A13_CUSTOMER_ENABLE")!="1" or environ.get("SMARTON_A13_CUSTOMER_READ_AUTHORIZED")!="1" or environ.get("SMARTON_A13_SOURCE_ENABLE")!="1":raise ValueError("worker delivery or A13 schema not approved")
        ids=[environ.get("SMARTON_WORKER_EVIDENCE_"+n,"") for n in ("ONE","TWO","THREE")]
        if len(set(ids))!=3 or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,96}",v) for v in ids):raise ValueError("worker evidence IDs")
        names=("smarton-queue-runtime-dsn","smarton-queue-reviewer-dsn","smarton-role-attempt-dsn",
               "smarton-production-usage-reviewer-dsn","smarton-a13-promotion-writer-dsn","smarton-a13-projection-writer-dsn","smarton-ga4-strategy-reader-dsn",
               "smarton-provider-authorization",*("smarton-evidence-"+v for v in ids))
        exact_protected_folder(p/"delivery"/"worker",names)
        plan=json.loads((p/"delivery"/"worker"/"smarton-provider-authorization").read_bytes())
        if {v["id"] for v in plan["inputs"]}!=set(ids):raise ValueError("worker evidence mismatch")


IDENTITY = ("smarton-oidc-policy.json","smarton-oidc-client-secret","smarton-oidc-cookie-key","smarton-session-view-key")

def validate(environ):
    raw=environ.get("SMARTON_SECRET_DIR","")
    p=Path(raw)
    if p.is_symlink():
        raise ValueError("secret directory symlink denied")
    if not raw or not p.is_absolute() or not p.is_dir() or any(x==".git" for x in p.parts):
        raise ValueError("external secret directory required")
    # Reject placement inside this application checkout (including resolved aliases).
    p=p.resolve(strict=True)
    checkout=Path(__file__).resolve().parents[2]
    if p == checkout or checkout in p.parents:
        raise ValueError("secret directory within checkout")
    if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}",environ.get("SMARTON_PROXY_IMAGE","")):
        raise ValueError("reviewed proxy image digest required")
    profile=environ.get("SMARTON_RUNTIME_PROFILE","production")
    bind=environ.get("SMARTON_BIND_ADDRESS","127.0.0.1")
    if profile not in ("production","local") or (profile=="local" and bind!="127.0.0.1") or bind not in ("127.0.0.1","0.0.0.0"):
        raise ValueError("explicit bind choice required")
    enable=environ.get("SMARTON_OIDC_ENABLE")
    if enable not in ("0","1"):
        raise ValueError("explicit identity activation choice required")
    files=[p/f for f in ("db-admin-password","db-server-key","db-server-cert","smarton-db-ca.pem","web-cert","web-key")]
    files += [p/"bootstrap"/n for n in (OWNER,*CANONICAL)]
    files += [p/"customer"/n for n in RUNTIME] + [p/"migrate"/OWNER]
    files += [p/"identity"/n for n in IDENTITY]
    if any(not f.is_file() or f.is_symlink() for f in files):
        raise ValueError("required secret files missing or symlinked")
    for dirname, allowed in (("bootstrap", (OWNER,*CANONICAL)), ("migrate",(OWNER,)),
                              ("customer",RUNTIME),("identity",IDENTITY)):
        folder=p/dirname
        if folder.is_symlink() or set(x.name for x in folder.iterdir())!=set(allowed):
            raise ValueError("unexpected role credentials in mounted directory")
    if enable=="1":
        keys=[(p/"identity"/n).read_bytes() for n in IDENTITY[-2:]]
        if any(len(k)!=32 for k in keys) or keys[0]==keys[1]:
            raise ValueError("invalid identity key files")
        policy=json.loads((p/"identity"/IDENTITY[0]).read_bytes())
        if not isinstance(policy,dict) or set(policy)!={"issuer","authorization_endpoint","token_endpoint","jwks_endpoint","client_id","provider_ref","keys","bindings","mfa_acr"}:
            raise ValueError("invalid identity policy")
        if not (p/"identity"/IDENTITY[1]).stat().st_size:
            raise ValueError("empty client secret")
    validate_profile_inputs(p,environ,enable)
    validate_ga4_customer_inputs(p,environ,enable)
    validate_a13_inputs(p,environ,enable)
    mode=environ.get("SMARTON_PROVIDER_MODE","local_chatgpt")
    delivery=environ.get("SMARTON_DELIVERY_AUTHORIZED","0")
    if mode=="customer_api_key":
        version=environ.get("SMARTON_VAULT_KEY_VERSION","")
        if profile!="production" or delivery!="1" or enable!="1" or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",version):
            raise ValueError("bad delivery authorization")
        master=p/"delivery"/("vault-master-"+version)
        writer=p/"delivery"/"vault-writer-password"
        import stat
        if any(f.is_symlink() or not f.is_file() or f.stat().st_uid!=0 or stat.S_IMODE(f.stat().st_mode) not in (0o400,0o440) for f in (master,writer)) or master.stat().st_size!=32:
            raise ValueError("bad delivery private mounts")
    elif mode!="local_chatgpt" or delivery!="0" or environ.get("SMARTON_VAULT_KEY_VERSION") is not None:
        raise ValueError("delivery is disabled")
    ga4=environ.get("SMARTON_GA4_ENABLE","0")
    flag=environ.get("SMARTON_GA4_READONLY_AUTHORIZED","0")
    if ga4=="1":
        if flag!="1" or enable!="1":raise ValueError("GA4 read-only approval absent")
        exact_protected_folder(p/"ga4",GA4)
    elif ga4!="0" or flag!="0":
        raise ValueError("GA4 must remain disabled")
    action=environ.get("SMARTON_ONBOARDING_ACTION","")
    operator=environ.get("SMARTON_ONBOARDING_DIR","")
    if action or operator:
        if action not in ("approve","apply","revoke") or not operator:raise ValueError("explicit onboarding mode required")
        folder=Path(operator)
        if folder==checkout or checkout in folder.parents:raise ValueError("operator files within checkout")
        exact_protected_folder(folder,OPERATOR)
    validate_a13_collection_modes(p,environ,mode,delivery)
    return True

if __name__ == "__main__":
    try:
        validate(os.environ)
        print("SMARTon deployment prerequisites present; external identity and release still separate")
    except Exception:
        raise SystemExit("SMARTon deployment prerequisite check failed") from None
