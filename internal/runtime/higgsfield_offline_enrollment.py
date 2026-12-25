"""Explicit private Higgsfield offline enrollment entry; never calls provider.

Root-owned FD 3: exact approved tenant/subject/environment/generation/key_version
JSON. FD 4: dedicated media KEK (32 bytes). FD 7: key_id/secret JSON.
FD 9: private root-owned 0700 media record directory. No argv secrets.
This review entry does not establish the production owner's credential grant;
a distinct authorized deployment/enrollment service must provision the FDs.
"""
import json
import os
import stat
import sys

from internal.vault.higgsfield_credentials import (
    MediaCredentialScope, MediaCredentialUnavailable, PrivateMediaCredentialStore,
    read_root_credential_fd, seal_credential, status_without_provider,
)


def _fail():
    raise MediaCredentialUnavailable("offline media enrollment unavailable") from None


def _root_file(fd, limit):
    if os.geteuid()!=0:
        _fail()
    try:
        a=os.fstat(fd)
        if (not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or
                stat.S_IMODE(a.st_mode) not in (0o400,0o600) or a.st_nlink!=1
                or not 0<a.st_size<=limit):
            _fail()
        raw=os.pread(fd,limit+1,0)
        b=os.fstat(fd)
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(
                b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) or len(raw)!=a.st_size:
            _fail()
        return raw
    except Exception:
        _fail()


def _scope(raw):
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):
            _fail()
        return d
    data=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    if type(data) is not dict or set(data)!={"tenant","subject","environment","generation","key_version"}:
        _fail()
    key_version=data.pop("key_version")
    return MediaCredentialScope(**data),key_version


def run():
    if (os.environ.get("SMARTON_HIGGSFIELD_OFFLINE_ENROLLMENT")!="review_private_media_fd_v1"
            or len(sys.argv)!=1 or os.geteuid()!=0
            or any(name in os.environ for name in ("HF_API_KEY_ID","HF_API_KEY_SECRET","HF_API_KEY","HIGGSFIELD_API_KEY","OPENAI_API_KEY"))):
        _fail()
    scope,version=_scope(_root_file(3,4096))
    # One explicit media KEK. No fallback to OpenAI/shared process variables.
    key=_root_file(4,32)
    if len(key)!=32:
        _fail()
    credential=read_root_credential_fd(7)
    record=seal_credential(scope,credential,key_version=version,
                           media_keyring=lambda requested:key if requested==version else None)
    with PrivateMediaCredentialStore(9) as store:
        store.enroll(record)
        exact=store.read_ciphertext(scope)
        if exact!=record:
            _fail()
    return status_without_provider(exact,scope)


def main():
    try:
        result=run()
        print(json.dumps(result,sort_keys=True,separators=(",",":")))
    except Exception:
        # Never print traceback, plaintext, file path, credential or raw DB error.
        print('{"error":"offline_media_enrollment_unavailable"}')
        return 78
    return 0


if __name__=="__main__":
    raise SystemExit(main())
