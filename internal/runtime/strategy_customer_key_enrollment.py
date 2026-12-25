"""Separate OPENAI key-enrollment entrypoint for the exact split strategy profile.

The old key-enrollment process remains unchanged and still refuses this newer
catalog. No provider call, no DeepSeek route, no generic role or provider
selection. Only an independently provisioned fixed OpenAI role/certificate and
exact split catalog can start this process.
"""
from contextlib import closing
import os
from pathlib import Path
import ssl
from internal.runtime.customer_key_enrollment import (
    DB_HOST, DB_NAME, Scope, _fail, _read, _cert_serial,
    EnrollmentApplication, BindingRepository, PrivateServer,
)
from internal.runtime.provider_vault_split_catalog import verify_openai_writer
from internal.vault.customer_keys import VaultAdminRepository, VaultCipher, ProviderMode

GATE="SMARTON_STRATEGY_KEY_ENROLLMENT_ENABLE"
DIR=Path("/run/secrets/smarton-strategy-key-enrollment")
def create_service(environ,directory=DIR):
    if os.geteuid()==0 or environ.get(GATE)!="1" or any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_","SMARTON_DB_")) for k in environ):_fail()
    if any(k.startswith("SMARTON_") and k!=GATE for k in environ):_fail()
    scope=Scope.from_bytes(_read(directory,"scope.json",4096))
    password=_read(directory,"db-password",256).decode("ascii")
    if not 32<=len(password)<=256 or any(ord(c)<33 or ord(c)>126 for c in password):_fail()
    master=_read(directory,"master.key",32);view=_read(directory,"view.key",32)
    if len(master)!=32 or len(view)!=32 or master==view:_fail()
    serial=_cert_serial(_read(directory,"db-client.pem",65536),_read(directory,"db-client.key",65536))
    for file in ("db-ca.pem","gateway-ca.pem","server.pem","server.key"):_read(directory,file,65536)
    if len({master,view,password.encode()})!=3:_fail()
    import psycopg
    def connect():
        db=psycopg.connect(host=DB_HOST,port=5432,dbname=DB_NAME,user="vault_writer",password=password,sslmode="verify-full",connect_timeout=4,
            sslrootcert=str(directory/"db-ca.pem"),sslcert=str(directory/"db-client.pem"),sslkey=str(directory/"db-client.key"),application_name="smarton-strategy-openai-enrollment",autocommit=True)
        try:
            verify_openai_writer(db,serial)
            db.autocommit=False
            return db
        except BaseException:
            db.close()
            raise
    with closing(connect()):pass
    cipher=VaultCipher(lambda v:master if v==scope.version else None,scope.version)
    app=EnrollmentApplication(BindingRepository(connect,scope),VaultAdminRepository(connect,cipher,
            expected_database=DB_NAME,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True),scope,view)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_2;tls.verify_mode=ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=str(directory/"gateway-ca.pem"))
    tls.load_cert_chain(str(directory/"server.pem"),str(directory/"server.key"))
    return scope,app,tls

def main():
    try:
        scope,app,tls=create_service(os.environ)
        with PrivateServer(scope,app,tls) as server:server.serve_forever()
    except Exception:raise SystemExit("SMARTon strategy private OpenAI enrollment unavailable") from None

if __name__=="__main__":main()
