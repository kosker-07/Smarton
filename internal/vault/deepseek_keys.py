"""Independent DeepSeek tenant cipher; no customer/OpenAI key or env discovery."""
from dataclasses import dataclass
from contextlib import closing
from hashlib import sha256
from internal.contracts.service import Context,Response
from internal.vault.customer_keys import valid_binding,_cap
import json,re,secrets,os,stat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from internal.skills.role_attempts import RoleAttemptRepository,_key_tuple
from internal.skills.loader import _hex

_REF=re.compile(r'deepseek-ref-[a-f0-9]{32}',re.ASCII)
_KEY=re.compile(r'[A-Za-z0-9_-]{20,512}',re.ASCII)
_VERSION=re.compile(r'[A-Za-z0-9_-]{1,64}',re.ASCII)
@dataclass(frozen=True,slots=True,repr=False)
class DeepSeekCiphertext:
    ref:str
    generation:int
    version:str
    nonce:bytes
    ciphertext:bytes

def _aad(t,r,g,v):return json.dumps(['smarton-deepseek-vault-v1',t,r,g,v],ensure_ascii=True,separators=(',',':')).encode('ascii')
def load_deepseek_master_key(version):
    """Separate fixed server secret path, no fallback into OpenAI vault."""
    if type(version) is not str or not _VERSION.fullmatch(version):raise ValueError('vault unavailable')
    fd=os.open('/run/secrets/smarton-deepseek-vault-master-'+version,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode) not in (0o400,0o440) or st.st_size!=32:raise ValueError('vault unavailable')
        key=os.read(fd,33)
        if len(key)!=32:raise ValueError('vault unavailable')
        return key
    finally:os.close(fd)

class DeepSeekCipher:
    def __init__(self,master_loader,version):
        if not callable(master_loader) or type(version) is not str or not _VERSION.fullmatch(version):raise ValueError('vault unavailable')
        self._load=master_loader;self._version=version
    def _aes(self,v):
        key=self._load(v)
        if type(key) is not bytes or len(key)!=32:raise ValueError('vault unavailable')
        return AESGCM(key)
    def encrypt(self,tenant,generation,key):
        if type(generation) is not int or not 1<=generation<=2**53-1 or type(key) is not str or not _KEY.fullmatch(key):raise ValueError('vault unavailable')
        ref='deepseek-ref-'+secrets.token_hex(16);nonce=secrets.token_bytes(12)
        return DeepSeekCiphertext(ref,generation,self._version,nonce,self._aes(self._version).encrypt(nonce,key.encode('ascii'),_aad(tenant,ref,generation,self._version)))
    def decrypt(self,tenant,row):
        if type(row) is not DeepSeekCiphertext or not _REF.fullmatch(row.ref) or not _VERSION.fullmatch(row.version) or type(row.generation) is not int or not 1<=row.generation<=2**53-1:raise ValueError('vault unavailable')
        key=self._aes(row.version).decrypt(row.nonce,row.ciphertext,_aad(tenant,row.ref,row.generation,row.version)).decode('ascii')
        if not _KEY.fullmatch(key):raise ValueError('vault unavailable')
        return key

class DeepSeekKeyResolver:
    def __init__(self,repo,cipher,*,enabled=False):
        if type(repo) is not RoleAttemptRepository or not repo._production_mode or repo._provider_mode!='deepseek' or type(cipher) is not DeepSeekCipher or type(enabled) is not bool:raise ValueError('vault unavailable')
        self._repo=repo;self._cipher=cipher;self._enabled=enabled
    def ready(self,ref,config):
        """A13 only, as in TenantKeyResolver; the other roles have their own check."""
        try:
            if not self._enabled or type(ref) is not str or not _REF.fullmatch(ref) or not _hex(config):return False
            k=self._repo._key
            return self._repo._run('SELECT snapshot_v1.customer_vault_worker_ready(%s,%s,%s,%s,%s,%s)',(k.tenant,k.subject,k.job_id,k.worker_actor,ref,config))==[(True,)]
        except Exception:return False
    def __call__(self,ref,config):
        try:
            if not self._enabled or type(ref) is not str or not _REF.fullmatch(ref) or not _hex(config):return None
            rows=self._repo._run('SELECT * FROM snapshot_v1.resolve_deepseek_key_cipher(%s,%s,%s,%s,%s,%s,%s)',(*_key_tuple(self._repo._key),ref,config))
            if len(rows)!=1 or len(rows[0])!=5 or rows[0][0]!=ref:return None
            return self._cipher.decrypt(self._repo._key.tenant,DeepSeekCiphertext(*rows[0]))
        except Exception:return None

class DeepSeekVaultAdminRepository:
    """No plaintext sent to PostgreSQL; role is execute-only with admin grant."""
    def __init__(self,connections,cipher,*,expected_database,enabled=False):
        if not callable(connections) or type(cipher) is not DeepSeekCipher or type(expected_database) is not str or type(enabled) is not bool:
            raise ValueError("vault configuration")
        self._connections=connections;self._cipher=cipher;self._db=expected_database
        self._enabled=enabled is True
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
                    row=db.execute("SELECT snapshot_v1.deepseek_admin_generation(%s,%s)",(context.tenant,context.subject)).fetchone()
                    if row is None or row[0] is None:return Response(403)
                    generation=row[0]
                    if type(generation) is not int or not 0<=generation<2**53-1:raise ValueError("generation")
                    if op=="rotate":
                        secret=self._cipher.encrypt(context.tenant,generation+1,api_key)
                        values=(secret.ref,secret.version,secret.nonce,secret.ciphertext)
                    else:values=(None,None,None,None)
                    actor_hash=sha256(json.dumps([context.tenant,context.subject],ensure_ascii=True,separators=(",",":")).encode()).digest()
                    result=db.execute("SELECT snapshot_v1.deepseek_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                      (context.tenant,context.subject,op,generation,*values,cap,actor_hash)).fetchone()
                    if result!=(True,):return Response(403)
            return Response(200,{"configured":op!="revoke"})
        except Exception:return Response(503)
    def handle(self,context,operation,body,binding=None):
        if operation=="rotate" and type(body) is dict and set(body)=={"apiKey","monthlyCapMinor"} and type(body["apiKey"]) is str and _KEY.fullmatch(body["apiKey"]) and type(body["monthlyCapMinor"]) is int and _cap(body["monthlyCapMinor"]):
            return self._run(context,"rotate",binding,body["apiKey"],body["monthlyCapMinor"])
        if operation=="revoke" and type(body) is dict and not body:return self._run(context,"revoke",binding)
        return Response(400)
