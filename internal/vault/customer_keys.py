"""Delivery-only customer key vault; no discovery, logging or live calls."""
from contextlib import closing
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json,re,secrets,os,stat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from internal.contracts.service import Context,Response

class ProviderMode(Enum):
    LOCAL_CHATGPT="local_chatgpt"
    CUSTOMER_API_KEY="customer_api_key"

def select_mode(value):
    """Strict config selector. No default or alternate provider fallback."""
    try:return ProviderMode(value)
    except (ValueError,TypeError):raise ValueError("provider mode unavailable") from None

@dataclass(frozen=True,slots=True)
class VaultConfiguration:
    mode:ProviderMode
    delivery_authorized:bool
    encryption_key_version:str|None

    @classmethod
    def from_server_config(cls,values):
        # Trusted server configuration only; no browser, environment credential
        # discovery, provider inference, or alternative mode.
        if type(values) is not dict or set(values)!={"providerMode","deliveryAuthorized","encryptionKeyVersion"}:
            raise ValueError("vault configuration unavailable")
        mode=select_mode(values["providerMode"])
        approved=values["deliveryAuthorized"];version=values["encryptionKeyVersion"]
        if type(approved) is not bool or (version is not None and (type(version) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",version))):
            raise ValueError("vault configuration unavailable")
        if mode is ProviderMode.CUSTOMER_API_KEY and approved and version is None:raise ValueError("vault configuration unavailable")
        return cls(mode,approved,version)

    @property
    def customer_key_enabled(self):
        return self.mode is ProviderMode.CUSTOMER_API_KEY and self.delivery_authorized and self.encryption_key_version is not None

_MAX=2**53-1
_REF=re.compile(r"ref-[a-f0-9]{32}",re.ASCII)
_VERSION=re.compile(r"[A-Za-z0-9_-]{1,64}",re.ASCII)
_KEY=re.compile(r"sk-[A-Za-z0-9_-]{17,509}",re.ASCII)

def _cap(value):return value is None or type(value) is int and 1<=value<=_MAX
def _aad(tenant,ref,generation,version):
    return json.dumps(["smarton-delivery-vault-v1",tenant,ref,generation,version],ensure_ascii=True,separators=(",",":")).encode("ascii")

@dataclass(frozen=True,slots=True,repr=False)
class VaultSessionBinding:
    binding_digest:bytes
    generation:int
    session_digest:bytes

def valid_binding(value):
    return (type(value) is VaultSessionBinding and type(value.binding_digest) is bytes and len(value.binding_digest)==32
            and type(value.session_digest) is bytes and len(value.session_digest)==32
            and type(value.generation) is int and 1<=value.generation<=_MAX)

@dataclass(frozen=True,slots=True,repr=False)
class EncryptedSecret:
    ref:str
    generation:int
    version:str
    nonce:bytes
    ciphertext:bytes

def load_delivery_configuration(environ):
    mode=environ.get("SMARTON_PROVIDER_MODE","local_chatgpt")
    flag=environ.get("SMARTON_DELIVERY_AUTHORIZED","0")
    if flag not in ("0","1"):raise ValueError("delivery configuration")
    return VaultConfiguration.from_server_config({"providerMode":mode,"deliveryAuthorized":flag=="1",
       "encryptionKeyVersion":environ.get("SMARTON_VAULT_KEY_VERSION")})

def load_master_key(version):
    if type(version) is not str or not _VERSION.fullmatch(version):raise ValueError("vault encryption unavailable")
    fd=os.open("/run/secrets/smarton-vault-master-"+version,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode) not in (0o400,0o440) or st.st_size!=32:
            raise ValueError("vault encryption unavailable")
        raw=os.read(fd,33)
        if len(raw)!=32:raise ValueError("vault encryption unavailable")
        return raw
    finally:os.close(fd)

class VaultCipher:
    """Server-owned versioned 32-byte AES key, distinct from database/API keys."""
    def __init__(self,key_loader,active_version):
        if not callable(key_loader) or type(active_version) is not str or not _VERSION.fullmatch(active_version):
            raise ValueError("vault encryption unavailable")
        self._loader=key_loader;self._version=active_version
    def _aes(self,version):
        key=self._loader(version)
        if type(key) is not bytes or len(key)!=32:raise ValueError("vault encryption unavailable")
        return AESGCM(key)
    def encrypt(self,tenant,generation,api_key):
        if type(api_key) is not str or not _KEY.fullmatch(api_key) or type(generation) is not int or not 1<=generation<=_MAX:
            raise ValueError("invalid credential")
        ref="ref-"+secrets.token_hex(16);nonce=secrets.token_bytes(12);version=self._version
        cipher=self._aes(version).encrypt(nonce,api_key.encode("ascii"),_aad(tenant,ref,generation,version))
        return EncryptedSecret(ref,generation,version,nonce,cipher)
    def decrypt(self,tenant,record):
        if type(record) is not EncryptedSecret or not _REF.fullmatch(record.ref) or not _VERSION.fullmatch(record.version) or type(record.generation) is not int or not 1<=record.generation<=_MAX:
            raise ValueError("vault decryption unavailable")
        raw=self._aes(record.version).decrypt(record.nonce,record.ciphertext,_aad(tenant,record.ref,record.generation,record.version))
        text=raw.decode("ascii")
        if not _KEY.fullmatch(text):raise ValueError("vault decryption unavailable")
        return text

class VaultAdminRepository:
    """No plaintext sent to PostgreSQL; role is execute-only with admin grant."""
    def __init__(self,connections,cipher,*,expected_database,mode,delivery_authorized=False):
        if not callable(connections) or type(cipher) is not VaultCipher or type(expected_database) is not str or type(mode) is not ProviderMode or type(delivery_authorized) is not bool:
            raise ValueError("vault configuration")
        self._connections=connections;self._cipher=cipher;self._db=expected_database
        self._enabled=mode is ProviderMode.CUSTOMER_API_KEY and delivery_authorized is True
    def _run(self,context,op,binding,api_key=None,cap=None):
        if not self._enabled:return Response(503)
        if type(context) is not Context or context.mfa is not True or not valid_binding(binding):return Response(403)
        if not _cap(cap):return Response(400)
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":raise ValueError("vault connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.vault_subject',true),''),
                     nullif(current_setting('smarton.vault_binding_digest',true),''),nullif(current_setting('smarton.vault_session_digest',true),''),
                     nullif(current_setting('smarton.vault_binding_generation',true),''),
                     NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                       AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                     NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                     FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if identity!=(self._db,"vault_writer","vault_writer",True,None,None,None,None,None,True,True):raise ValueError("vault connection")
                    for setting,value in (("smarton.tenant",context.tenant),("smarton.vault_subject",context.subject),
                        ("smarton.vault_binding_digest",binding.binding_digest.hex()),("smarton.vault_session_digest",binding.session_digest.hex()),
                        ("smarton.vault_binding_generation",str(binding.generation))):
                        if db.execute("SELECT set_config(%s,%s,true)",(setting,value)).fetchone()!=(value,):raise ValueError("binding")
                    if op=="status":
                        row=db.execute("SELECT * FROM snapshot_v1.vault_admin_status(%s,%s)",(context.tenant,context.subject)).fetchone()
                        if row is None:return Response(403)
                        configured,cap_value=row
                        if type(configured) is not bool or not _cap(cap_value) or (not configured and cap_value is not None):raise ValueError("status")
                        return Response(200,{"deliveryAuthorized":True,"configured":configured,"monthlyCapMinor":cap_value})
                    row=db.execute("SELECT * FROM snapshot_v1.vault_generation(%s,%s)",(context.tenant,context.subject)).fetchone()
                    if row is None:return Response(403)
                    generation,revision=row
                    if any(type(x) is not int or not 0<=x<_MAX for x in (generation,revision)):raise ValueError("generation")
                    if op=="rotate":
                        secret=self._cipher.encrypt(context.tenant,generation+1,api_key)
                        values=(secret.ref,secret.version,secret.nonce,secret.ciphertext)
                    else:values=(None,None,None,None)
                    actor_hash=sha256(json.dumps([context.tenant,context.subject],ensure_ascii=True,separators=(",",":")).encode()).digest()
                    result=db.execute("SELECT snapshot_v1.vault_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                      (context.tenant,context.subject,op,generation,revision,*values,cap,actor_hash)).fetchone()
                    if result!=(True,):return Response(403)
            return Response(200,{"configured":op!="revoke"})
        except Exception:return Response(503)
    def handle(self,context,operation,body,binding=None):
        if operation=="status" and body is None:return self._run(context,"status",binding)
        if operation=="rotate" and type(body) is dict and set(body)=={"apiKey","monthlyCapMinor"} and type(body["apiKey"]) is str and _KEY.fullmatch(body["apiKey"]) and _cap(body["monthlyCapMinor"]):
            return self._run(context,"rotate",binding,body["apiKey"],body["monthlyCapMinor"])
        if operation=="cap" and type(body) is dict and set(body)=={"monthlyCapMinor"} and _cap(body["monthlyCapMinor"]):
            return self._run(context,"cap",binding,cap=body["monthlyCapMinor"])
        if operation=="revoke" and type(body) is dict and not body:return self._run(context,"revoke",binding)
        return Response(400)

class TenantKeyResolver:
    """Only the consumed, exact production attempt can decrypt its tenant key.
    repo capability is the existing scoped RoleAttemptRepository; no fallback.
    """
    def __init__(self,repo,cipher,key,*,mode,delivery_authorized=False):
        from internal.skills.role_attempts import RoleAttemptRepository
        from internal.skills.role_execution import _key_ok
        if type(repo) is not RoleAttemptRepository or type(cipher) is not VaultCipher or not _key_ok(key) or repo._key!=key or type(mode) is not ProviderMode or type(delivery_authorized) is not bool:
            raise ValueError("vault resolver configuration")
        self._repo=repo;self._cipher=cipher;self._key=key
        self._enabled=mode is ProviderMode.CUSTOMER_API_KEY and delivery_authorized is True and repo._production_mode
    def ready(self,ref,configuration_sha256):
        from internal.skills.loader import _hex
        if not self._enabled or type(ref) is not str or not _REF.fullmatch(ref) or not _hex(configuration_sha256):return False
        try:
            k=self._key
            rows=self._repo._run("SELECT snapshot_v1.customer_vault_worker_ready(%s,%s,%s,%s,%s,%s)",
                (k.tenant,k.subject,k.job_id,k.worker_actor,ref,configuration_sha256))
            return rows==[(True,)]
        except Exception:return False
    def __call__(self,ref,configuration_sha256):
        from internal.skills.loader import _hex
        if not self._enabled or type(ref) is not str or not _REF.fullmatch(ref) or not _hex(configuration_sha256):return None
        try:
            k=self._key
            rows=self._repo._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",
                (k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,ref,configuration_sha256))
            if len(rows)!=1 or len(rows[0])!=5 or rows[0][0]!=ref:return None
            return self._cipher.decrypt(k.tenant,EncryptedSecret(*rows[0]))
        except Exception:return None
