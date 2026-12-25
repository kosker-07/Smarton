"""Private DeepSeek administration adapter for the split strategy profile.

No HTTP/customer-gateway route, provider send, key decryption or ambient
credential lookup. One independently provisioned exact tenant/subject
scope and dedicated role/certificate. Earlier legacy adapter stays unchanged.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from contextlib import closing
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from internal.contracts.service import Context,Response
from internal.vault.customer_keys import valid_binding,_cap
from internal.vault.deepseek_keys import DeepSeekVaultAdminRepository,DeepSeekCipher
from internal.runtime.customer_key_enrollment import DB_HOST,DB_NAME,_read,_scope_text,_unique
from internal.runtime.provider_vault_split_catalog import verify_deepseek_writer

GATE="SMARTON_STRATEGY_DEEPSEEK_ENROLLMENT_ENABLE"
DIR=Path("/run/secrets/smarton-strategy-deepseek-enrollment")
_VERSION=re.compile(r"[A-Za-z0-9_-]{1,64}",re.ASCII)
def _fail():raise ValueError("private DeepSeek enrollment unavailable")
@dataclass(frozen=True,slots=True,repr=False)
class Scope:
    tenant:str
    subject:str
    version:str
    def __post_init__(self):
        if not _scope_text(self.tenant) or not _scope_text(self.subject) or type(self.version) is not str or not _VERSION.fullmatch(self.version):_fail()
    @classmethod
    def from_bytes(cls,raw):
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique)
        if type(data) is not dict or set(data)!={"tenant","subject","masterKeyVersion"}:_fail()
        return cls(data["tenant"],data["subject"],data["masterKeyVersion"])

def _cert_serial(cert_bytes,key_bytes):
    cert=x509.load_pem_x509_certificate(cert_bytes)
    names=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cert.subject)!=1 or len(names)!=1 or names[0].value!="deepseek_vault_writer":_fail()
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:_fail()
    if set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)!={ExtendedKeyUsageOID.CLIENT_AUTH}:_fail()
    key=serialization.load_pem_private_key(key_bytes,password=None)
    spki=lambda k:k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(key.public_key())!=spki(cert.public_key()):_fail()
    return cert.serial_number

class SplitDeepSeekVaultAdminRepository(DeepSeekVaultAdminRepository):
    """Same rotate/revoke protocol and cipher, distinct exact scoped principal.
    Each supplied connection MUST be live PostgreSQL mTLS with the dedicated
    certificate serial and exact fixed split policies/role inventories.
    """
    def __init__(self,connections,cipher,*,scope,serial,enabled=False):
        if type(scope) is not Scope or type(serial) is not int or serial<=0:_fail()
        super().__init__(connections,cipher,expected_database=DB_NAME,enabled=enabled)
        self._scope=scope;self._serial=serial

    def _run(self,context,op,binding,api_key=None,cap=None):
        if not self._enabled:return Response(503)
        if type(context) is not Context or context.mfa is not True or not valid_binding(binding) or (context.tenant,context.subject)!=(self._scope.tenant,self._scope.subject):return Response(403)
        if not _cap(cap):return Response(400)
        try:
            with closing(self._connections()) as db:
                verify_deepseek_writer(db,self._serial)
                db.autocommit=False
                if db.info.transaction_status.name!="IDLE":_fail()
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
                     NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if identity!=(DB_NAME,"deepseek_vault_writer","deepseek_vault_writer",True,None,None,None,None,None,True,True):_fail()
                    for setting,value in (("smarton.tenant",context.tenant),("smarton.vault_subject",context.subject),
                        ("smarton.vault_binding_digest",binding.binding_digest.hex()),("smarton.vault_session_digest",binding.session_digest.hex()),
                        ("smarton.vault_binding_generation",str(binding.generation))):
                        if db.execute("SELECT set_config(%s,%s,true)",(setting,value)).fetchone()!=(value,):_fail()
                    row=db.execute("SELECT snapshot_v1.deepseek_admin_generation(%s,%s)",(context.tenant,context.subject)).fetchone()
                    if row is None or row[0] is None:return Response(403)
                    generation=row[0]
                    if type(generation) is not int or not 0<=generation<2**53-1:_fail()
                    if op=="rotate":
                        secret=self._cipher.encrypt(context.tenant,generation+1,api_key)
                        values=(secret.ref,secret.version,secret.nonce,secret.ciphertext)
                    elif op=="revoke":values=(None,None,None,None)
                    else:return Response(400)
                    actor_hash=hashlib.sha256(json.dumps([context.tenant,context.subject],ensure_ascii=True,separators=(",",":")).encode()).digest()
                    result=db.execute("SELECT snapshot_v1.deepseek_admin_write(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (context.tenant,context.subject,op,generation,*values,cap,actor_hash)).fetchone()
                    if result!=(True,):return Response(403)
            return Response(200,{"configured":op!="revoke"})
        except Exception:return Response(503)

def create_repository(environ,directory=DIR):
    # Operator composition only; not registered as a public HTTP service.
    if os.geteuid()==0 or environ.get(GATE)!="1" or any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_","SMARTON_DB_")) for k in environ):_fail()
    if any(k.startswith("SMARTON_") and k!=GATE for k in environ):_fail()
    scope=Scope.from_bytes(_read(directory,"scope.json",4096))
    password=_read(directory,"db-password",256).decode("ascii")
    if not 32<=len(password)<=256 or any(ord(c)<33 or ord(c)>126 for c in password):_fail()
    master=_read(directory,"master.key",32)
    if len(master)!=32 or master==password.encode():_fail()
    serial=_cert_serial(_read(directory,"db-client.pem",65536),_read(directory,"db-client.key",65536))
    _read(directory,"db-ca.pem",65536)
    import psycopg
    def connect():
        return psycopg.connect(host=DB_HOST,port=5432,dbname=DB_NAME,user="deepseek_vault_writer",password=password,
            sslmode="verify-full",connect_timeout=4,sslrootcert=str(directory/"db-ca.pem"),sslcert=str(directory/"db-client.pem"),
            sslkey=str(directory/"db-client.key"),application_name="smarton-private-strategy-deepseek-enrollment",autocommit=True)
    with closing(connect()) as db:verify_deepseek_writer(db,serial)
    cipher=DeepSeekCipher(lambda v:master if v==scope.version else None,scope.version)
    return SplitDeepSeekVaultAdminRepository(connect,cipher,scope=scope,serial=serial,enabled=True)
