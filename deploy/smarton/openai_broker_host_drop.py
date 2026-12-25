"""Fixed review-only privileged drop shim; no secret, socket or plan access."""
import os,sys

def main():
    if os.getuid()!=0 or os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in ('broker','worker'):
        return 78
    role=sys.argv[1];uid=42042 if role=='broker' else 42041
    # Docker supplies a supplementary group even for a numeric USER. Do not
    # relax the actual peer verifier: only startup SETGID/SETUID are granted.
    os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
    if os.getresgid()!=(uid,uid,uid) or os.getresuid()!=(uid,uid,uid) or os.getgroups()!=[]:
        return 78
    executable='/usr/local/bin/python3'
    os.execve(executable,[executable,'-I','-B','/review/deploy/smarton/openai_broker_host_review.py',role],{'PATH':'/usr/local/bin:/usr/bin:/bin'})
    return 78

if __name__=='__main__':sys.exit(main())
