"""Actual root-FD enrollment -> encrypted record -> PG media gateway fixture.

Synthetic credentials only; fixture private directory is deleted after the
test. No real provider socket or credit. No production composition introduced.
"""
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
sys.path.insert(0,str(Path(__file__).resolve().parent))
import higgsfield_media_gateway_case as pg
from internal.connectors.higgsfield_media import request_digest,MediaPermit
from internal.vault.higgsfield_credentials import (
    MediaCredentialScope,MediaCredentialUnavailable,PrivateMediaCredentialStore,open_credential)

class RootFDVaultFixture:
    def __init__(self,root):
        if os.geteuid()!=0:
            raise AssertionError("disposable root FD fixture required")
        self.root=Path(root)
        self.store=self.root/"vault";self.store.mkdir(mode=0o700)
        self.key=os.urandom(32)
        self.enrolled={}
        self.opens=0;self.auth_checks=0;self.auth_tenants=set()
    @staticmethod
    def pair(scope):
        suffix=scope.tenant+"-g"+str(scope.generation)
        return ("fixture-media-id-"+suffix,"fixture-media-secret-"+suffix)
    def ring(self,version):
        return self.key if version=="media-fixture-v1" else None
    def enroll(self,scope):
        key_id,secret=self.pair(scope)
        files={3:json.dumps({**scope.metadata(),"key_version":"media-fixture-v1"}).encode("ascii"),
               4:self.key,7:json.dumps({"key_id":key_id,"secret":secret}).encode("ascii")}
        fds={}
        with tempfile.TemporaryDirectory(dir=self.root) as inputs:
            path=Path(inputs)
            try:
                for destination,raw in files.items():
                    p=path/str(destination);p.write_bytes(raw);os.chmod(p,0o400)
                    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
                    try:fds[destination]=fcntl.fcntl(fd,fcntl.F_DUPFD,20)
                    finally:os.close(fd)
                fd=os.open(self.store,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:fds[9]=fcntl.fcntl(fd,fcntl.F_DUPFD,20)
                finally:os.close(fd)
                # Only exact approved fixture FDs and fixed module entry are
                # inherited. No credential values in argv or environment.
                wrapper=("import os,sys\n"
                     "for dst,src in "+repr(fds)+".items(): os.dup2(src,dst,inheritable=True)\n"
                     "os.execvpe(sys.executable,[sys.executable,'-B','-m','internal.runtime.higgsfield_offline_enrollment'],os.environ)\n")
                env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8",
                    "SMARTON_HIGGSFIELD_OFFLINE_ENROLLMENT":"review_private_media_fd_v1"}
                r=subprocess.run([sys.executable,"-B","-c",wrapper],pass_fds=tuple(fds.values()),
                    cwd=pg.ROOT,env=env,capture_output=True,timeout=10)
                if r.returncode!=0 or any(value.encode() in r.stdout+r.stderr for value in (key_id,secret)):
                    raise AssertionError("FD enrollment failed or disclosed data")
                expected={"provider":"higgsfield","credentialStored":True,
                    "connectionStatus":"CREDENTIAL_STORED_NOT_VERIFIED","fundsVerified":False,
                    "generationAuthorized":False}
                if json.loads(r.stdout)!=expected:
                    raise AssertionError("FD enrollment status invalid")
            finally:
                for fd in fds.values():os.close(fd)
        rec=self.read(scope)
        encoded=rec.encode()
        if any(value.encode() in encoded for value in (key_id,secret)):
            raise AssertionError("plaintext in sealed record")
        digest=hashlib.sha256(encoded).hexdigest()
        self.enrolled[scope]=digest
        return digest
    def read(self,scope):
        fd=os.open(self.store,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            with PrivateMediaCredentialStore(fd) as store:
                return store.read_ciphertext(scope)
        finally:os.close(fd)
    def has_ciphertext(self,scope):
        try:return hashlib.sha256(self.read(scope).encode()).hexdigest()==self.enrolled.get(scope)
        except MediaCredentialUnavailable:return False
    def resolve(self,gateway,req,operation,handle,scope):
        # Even a correctly encrypted record for another tenant/generation
        # cannot be opened by the current peer's exact PG-backed authority.
        rec=self.read(scope)
        if hashlib.sha256(rec.encode()).hexdigest()!=self.enrolled.get(scope):
            raise MediaCredentialUnavailable("media enrollment unavailable")
        def authority(expected):
            p=gateway.current(req,request_digest(req),operation,handle)
            if type(p) is not MediaPermit or p.credential_scope!=expected or p.configured is not True or p.policy_current is not True:
                return False
            if operation=="submit":
                return (0<p.quote_microusd==p.reserved_microusd<=min(p.funded_microusd,p.separate_media_budget_microusd)
                        and p.quote_expires_at>time.time())
            return operation in ("estimate","status","cancel")
        c=open_credential(rec,expected=scope,media_keyring=self.ring,current_authority=authority)
        self.opens+=1
        return c
    def denied(self,gateway,req,operation,handle,scope):
        try:self.resolve(gateway,req,operation,handle,scope)
        except MediaCredentialUnavailable:return True
        return False
    def verify_auth(self,req,headers):
        scope=MediaCredentialScope(req.tenant,req.subject,"development",1)
        key_id,secret=self.pair(scope)
        actual=headers.get("Authorization")
        if type(actual) is not str or not hmac.compare_digest(actual,"Key "+key_id+":"+secret):
            raise AssertionError("synthetic authorization mismatch")
        self.auth_checks+=1;self.auth_tenants.add(req.tenant)

def main():
    with tempfile.TemporaryDirectory(prefix="media-fixture-") as root:
        fixture=RootFDVaultFixture(root)
        # PostgreSQL uses its local libpq connection. A provider HTTPS client
        # or raw Python socket connection is forbidden across this entire run.
        with patch("internal.connectors.higgsfield_media._https_once",side_effect=AssertionError("provider wire forbidden")) as wire, \
             patch("http.client.HTTPSConnection",side_effect=AssertionError("provider HTTPS forbidden")) as https, \
             patch("socket.create_connection",side_effect=AssertionError("Python network forbidden")) as socket:
            fixture.network_zero=lambda:not (wire.call_count or https.call_count or socket.call_count)
            pg.main(credential_fixture=fixture)

if __name__=="__main__":main()
