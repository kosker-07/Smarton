import fcntl
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from internal.vault.higgsfield_credentials import MediaCredentialScope, PrivateMediaCredentialStore, open_credential


@unittest.skipUnless(os.geteuid()==0, "requires disposable root-only fixture")
class OfflineEnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.store=self.root/"store"
        self.store.mkdir(mode=0o700)
        self.scope=MediaCredentialScope("fictional-tenant","fixture-media-owner","development",1)
        self.key=b"m"*32
        self.inputs={
            3:json.dumps({**self.scope.metadata(),"key_version":"media-v1"}).encode("ascii"),
            4:self.key,
            7:b'{"key_id":"fixture-api-id","secret":"fixture-api-secret"}'}
        self.files={}
        for n,blob in self.inputs.items():
            p=self.root/str(n);p.write_bytes(blob);os.chmod(p,0o400);self.files[n]=p

    def tearDown(self):
        self.tmp.cleanup()

    def call(self,gate=True,ambient=False,mode_bad=False):
        if mode_bad:os.chmod(self.files[7],0o644)
        fds={}
        try:
            for dst,path in self.files.items():
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                fds[dst]=fcntl.fcntl(fd,fcntl.F_DUPFD,20);os.close(fd)
            fd=os.open(self.store,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            fds[9]=fcntl.fcntl(fd,fcntl.F_DUPFD,20);os.close(fd)
            env={k:v for k,v in os.environ.items() if k not in ("HF_API_KEY_ID","HF_API_KEY_SECRET","HF_API_KEY","HIGGSFIELD_API_KEY","OPENAI_API_KEY","SMARTON_HIGGSFIELD_OFFLINE_ENROLLMENT")}
            if gate:env["SMARTON_HIGGSFIELD_OFFLINE_ENROLLMENT"]="review_private_media_fd_v1"
            if ambient:env["HF_API_KEY_SECRET"]="fixture-ambient"
            wrapper=(
                "import os,sys\n"
                "for dst,src in "+repr(fds)+".items(): os.dup2(src,dst,inheritable=True)\n"
                "os.execvpe(sys.executable,[sys.executable,'-B','-m','internal.runtime.higgsfield_offline_enrollment'],os.environ)\n")
            r=subprocess.run([sys.executable,"-B","-c",wrapper],pass_fds=tuple(fds.values()),
                env=env,capture_output=True,timeout=10,text=True)
            for part in ("fixture-api-id","fixture-api-secret","fixture-ambient"):
                self.assertNotIn(part,r.stdout+r.stderr)
            return r.returncode,json.loads(r.stdout)
        finally:
            for fd in fds.values():os.close(fd)

    def test_actual_root_entry_default_off_ambient_wrong_mode_no_write(self):
        for args in ({"gate":False},{"ambient":True},{"mode_bad":True}):
            rc,out=self.call(**args)
            self.assertEqual(rc,78)
            self.assertEqual(out,{"error":"offline_media_enrollment_unavailable"})
            self.assertEqual(list(self.store.iterdir()),[])

    def test_actual_fd_enrollment_immutable_and_explicitly_not_verified(self):
        rc,out=self.call()
        self.assertEqual(rc,0)
        self.assertEqual(out,{"provider":"higgsfield","credentialStored":True,
            "connectionStatus":"CREDENTIAL_STORED_NOT_VERIFIED","fundsVerified":False,
            "generationAuthorized":False})
        files=list(self.store.iterdir());self.assertEqual(len(files),1)
        self.assertNotIn(b"fixture-api-secret",files[0].read_bytes())
        original=files[0].read_bytes()
        fd=os.open(self.store,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            with PrivateMediaCredentialStore(fd) as store:
                rec=store.read_ciphertext(self.scope)
                credential=open_credential(rec,expected=self.scope,
                    media_keyring=lambda version:self.key if version=="media-v1" else None,
                    current_authority=lambda _:True)
                self.assertEqual(credential.authorization_header(),"Key fixture-api-id:fixture-api-secret")
        finally:os.close(fd)
        rc,out=self.call()
        self.assertEqual(rc,78)
        self.assertEqual(files[0].read_bytes(),original)


if __name__=="__main__":
    unittest.main()
