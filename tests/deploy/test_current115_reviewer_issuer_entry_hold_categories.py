"""Offline shell-prefix category regression only; no active issuer or authority.
The runnable offline copy has its terminal Keycloak exec removed, and uses
dummy structural files not an actual operator approval. Actual image is run
only in the existing no-approval default-HOLD case.
"""
import hashlib,os,re,subprocess,tempfile,time,unittest
from pathlib import Path
import current115_native_reviewer_e2e_host as host
ROOT=Path(__file__).resolve().parents[2]
ENTRY="deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh"
BASE="4fd7e6017eba3d3cfb0f50be916bc3b2dc688cfe"
CATS=("ENTRY_IDENTITY","FIXTURE_GATE","APPROVAL_ENV_FORMAT","ROOT_DIRECTORY_METADATA","READONLY_MOUNTS","MOUNT_INVENTORY","AMBIENT_ENV","MOUNT_FILE_METADATA","MOUNT_FILE_SIZE","REALM_METADATA","REALM_SIZE","PROJECTION_DIGEST","PROJECTION_SHAPE","PROJECTION_BINDING","ARTIFACT_DIGEST_FORMAT","ARTIFACT_DIGEST_MATCH","EXPIRY_FORMAT","EXPIRY_RANGE","DB_PASSWORD_FORMAT","DB_PASSWORD_BYTES")
MARK="SMARTON_REVIEWER_ISSUER_ENTRY_HOLD_"
ROOT_MOUNT="/run/smarton-metadata-reviewer-active"
REALM_MOUNT="/opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json"
ENV_ROOT="SMARTON_CURRENT115_REVIEWER_ROOT_APPROVAL_SHA256"
ENV_NATIVE="SMARTON_CURRENT115_REVIEWER_NATIVE_APPROVAL_SHA256"
ENV_REQUEST="SMARTON_CURRENT115_REVIEWER_NATIVE_REQUEST_SHA256"
ENV_PROJECTION="SMARTON_CURRENT115_REVIEWER_PROJECTION_SHA256"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(p,raw,mode=0o440):
    p.write_bytes(raw);os.chown(p,0,0);p.chmod(mode)
def parser_source(current):
    a=current.index("# Linux mountinfo fields:")
    end='readonly_mount(){ readonly_mount_records "$1" < /proc/self/mountinfo; }'
    b=current.index(end,a)+len(end)
    return current[a:b]
def require_probe():
    assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_ISSUER_ENTRY_OFFLINE_DIAGNOSTIC_ONLY")=="yes" and host.REVIEWED_E2E_PINS==()
class EntryDiagnostic(unittest.TestCase):
    def test_only_fixed_hold_categories_no_condition_changes(self):
        original=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show",BASE+":"+ENTRY],check=True,capture_output=True).stdout
        self.assertEqual(hashlib.sha1(b"blob "+str(len(original)).encode()+b"\0"+original).hexdigest(),"ae36ea899773d107c8db8b321cce4517c55f33b3")
        current=(ROOT/ENTRY).read_text()
        self.assertEqual(tuple(re.findall(r"\|\| hold ([A-Z_]+)(?=;|$)",current,re.M)),CATS)
        stripped=re.sub(r"\|\| hold [A-Z_]+(?=;|$)","|| hold",current,flags=re.M)
        stripped=stripped.replace('printf \'SMARTON_REVIEWER_ISSUER_ENTRY_HOLD_%s\\n\' "$1" >&2; ','')
        parser=parser_source(stripped)
        legacy=next(line for line in original.decode().splitlines() if line.startswith("readonly_mount(){"))
        self.assertIn("awk -v",legacy);self.assertNotIn("awk ",parser)
        self.assertEqual(stripped.replace(parser,legacy).encode(),original)
        self.assertIn("exec env -i",current)
        for cat in CATS:
            self.assertEqual(host.issuer_log_categories((MARK+cat+"\nSECRET").encode()),["entry_hold_"+cat.lower()])
        self.assertEqual(host.issuer_log_categories((MARK+"UNKNOWN_SECRET\n").encode()),[])
    def test_actual_offline_prefix_all_twenty_and_default_image(self):
        require_probe()
        tag=os.environ["SMARTON_ISSUER_ENTRY_OFFLINE_IMAGE"]
        self.assertRegex(tag,r"^smarton-issuer-entry-offline:[0-9]+$")
        current=(ROOT/ENTRY).read_text()
        assert current.count("exec env -i")==1
        prefix=current[:current.index("exec env -i")]+"printf '%s\\n' OFFLINE_PREFIX_REACHED_NO_ISSUER >&2\nexit 78\n"
        self.assertNotIn("/opt/keycloak/bin/kc.sh",prefix)
        # Actual image itself only sees its no-approval default entry.
        default=subprocess.run(["docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","1000:0",tag],capture_output=True,timeout=30)
        self.assertEqual(default.returncode,78)
        self.assertIn((MARK+"FIXTURE_GATE").encode(),default.stderr.splitlines())
        def exercise(case,image):
            with tempfile.TemporaryDirectory(prefix="smarton-issuer-entry-offline-") as td:
                work=Path(td);root=work/"files";root.mkdir();os.chown(root,0,0);root.chmod(0o750)
                realm=work/"realm.json";write(realm,b'{"offline_shape_only":true}\n')
                script=work/"entry-prefix.sh";write(script,prefix.encode(),0o444)
                files={"identity-db-ca.pem":b"offline-dummy-db-ca","identity-db-password":b"A"*48,"issuer-ca.pem":b"offline-dummy-issuer-ca","issuer-tls-cert.pem":b"offline-dummy-cert","issuer-tls-key.pem":b"offline-dummy-key"}
                for k,v in files.items():write(root/k,v)
                env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY":"yes","SMARTON_CURRENT115_NATIVE_REVIEWER_IDP_ENABLE":"1",ENV_ROOT:"a"*64,ENV_NATIVE:"b"*64,ENV_REQUEST:"c"*64}
                lines=["SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_IDP_DISPOSABLE_V1",env[ENV_ROOT],env[ENV_NATIVE],env[ENV_REQUEST],"1234567890123456789",
                       sha(realm.read_bytes()),sha(files["identity-db-ca.pem"]),sha(files["issuer-tls-cert.pem"]),sha(files["issuer-ca.pem"]),str(int(time.time())+120),"fixture-only"]
                if case=="PROJECTION_SHAPE":lines[10]="offline-invalid-shape"
                if case=="PROJECTION_BINDING":lines[1]="d"*64
                if case=="ARTIFACT_DIGEST_FORMAT":lines[5]="invalid"
                if case=="ARTIFACT_DIGEST_MATCH":lines[5]="f"*64
                if case=="EXPIRY_FORMAT":lines[9]="invalid"
                if case=="EXPIRY_RANGE":lines[9]=str(int(time.time())-30)
                projection=("\n".join(lines)+"\n").encode();write(root/"projection.txt",projection);env[ENV_PROJECTION]=sha(projection)
                if case=="FIXTURE_GATE":env["SMARTON_CURRENT115_NATIVE_REVIEWER_IDP_ENABLE"]="0"
                if case=="APPROVAL_ENV_FORMAT":env[ENV_ROOT]="invalid"
                if case=="ROOT_DIRECTORY_METADATA":root.chmod(0o700)
                if case=="MOUNT_INVENTORY":write(root/"extra-offline",b"x")
                if case=="AMBIENT_ENV":env["KC_DB_PASSWORD"]="offline-dummy-only"
                if case=="MOUNT_FILE_METADATA":(root/"issuer-ca.pem").chmod(0o400)
                if case=="MOUNT_FILE_SIZE":write(root/"issuer-ca.pem",b"")
                if case=="REALM_METADATA":realm.chmod(0o400)
                if case=="REALM_SIZE":write(realm,b"")
                if case=="PROJECTION_DIGEST":env[ENV_PROJECTION]="f"*64
                if case=="DB_PASSWORD_FORMAT":write(root/"identity-db-password",b"x")
                if case=="DB_PASSWORD_BYTES":write(root/"identity-db-password",b"A"*48+b"\n\n")
                args=["docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","1000:0","--entrypoint","/bin/bash"]
                for k,v in env.items():args+=["-e",k+"="+v]
                args+=["--mount","type=bind,source="+str(root)+",target="+ROOT_MOUNT+("" if case=="READONLY_MOUNTS" else ",readonly"),
                       "--mount","type=bind,source="+str(realm)+",target="+REALM_MOUNT+",readonly",
                       "--mount","type=bind,source="+str(script)+",target=/offline-entry-prefix.sh,readonly",image,"/offline-entry-prefix.sh"]
                if case=="ENTRY_IDENTITY":args.append("offline-arg")
                q=subprocess.run(args,capture_output=True,timeout=30)
                # Print no raw output; only exact fixed diagnostic tags or
                # offline no-issuer terminal. Dummy material never leaves test.
                tags=[k for k in CATS if (MARK+k).encode() in q.stderr.splitlines()]
                reached=b"OFFLINE_PREFIX_REACHED_NO_ISSUER" in q.stderr.splitlines()
                self.assertEqual(q.returncode,78,(case,q.returncode,tags,reached))
                if case=="KEYCLOAK_BASELINE":
                    self.assertTrue(reached and not tags,(case,tags,reached))
                    # Same actual image and two actual ro mounts. Bash reads
                    # mountinfo directly to distinguish missing awk from a
                    # genuinely non-readonly or missing mount. Never print
                    # mount paths or full mountinfo.
                    diagnostic=r'''a=0; r=0; f=0
command -v awk >/dev/null 2>&1 && a=1
while IFS=' ' read -r -a fields; do
  case ",${fields[5]}," in
    *,ro,*) case "${fields[4]}" in
      /run/smarton-metadata-reviewer-active) r=1;;
      /opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json) f=1;;
    esac;;
  esac
done < /proc/self/mountinfo
printf 'AWK_PRESENT=%s ROOT_RO=%s REALM_RO=%s\n' "$a" "$r" "$f"
'''
                    diag=subprocess.run(args[:-1]+["-c",diagnostic],capture_output=True,timeout=30)
                    self.assertEqual(diag.returncode,0)
                    self.assertEqual(diag.stdout.strip(),b"AWK_PRESENT=0 ROOT_RO=1 REALM_RO=1")
                    print("ACTUAL_ISSUER_IMAGE_BASH_READONLY_MOUNTS_PASS_AWK_ABSENT",flush=True)
                elif case=="BASELINE":self.assertTrue(reached and not tags,(case,tags,reached))
                else:self.assertEqual(tags,[case],(case,tags,reached));self.assertFalse(reached)
        exercise("KEYCLOAK_BASELINE",tag)
        for cat in CATS:
            with self.subTest(category=cat):exercise(cat,tag)
        print("ACTUAL_OFFLINE_ISSUER_ENTRY_ALL_20_FIXED_HOLD_CATEGORIES_NO_EXEC",flush=True)
    def test_actual_image_mount_parser_strict_records(self):
        require_probe()
        tag=os.environ["SMARTON_ISSUER_ENTRY_OFFLINE_IMAGE"]
        p=ROOT_MOUNT
        def rec(path=p,opts="ro,nosuid",identity="41 25 8:1",tail="- ext4 /dev/offline rw"):
            return (identity+" / "+path+" "+opts+" "+tail+"\n").encode()
        good=rec();other=rec("/offline/other","rw,nosuid","42 25 8:1")
        rows=[
            ("exact_ro",good,True),("other_then_exact",other+good,True),
            ("optional_fields",rec(tail="shared:7 - ext4 /dev/offline rw"),True),
            ("no_target",other,False),("prefix_not_exact",rec(p+"-other"),False),
            ("writable",rec(opts="rw,nosuid"),False),("ro_substring",rec(opts="rofoo,nosuid"),False),
            ("ro_and_rw",rec(opts="ro,rw"),False),("ro_duplicate",rec(opts="ro,ro"),False),
            ("empty_option",rec(opts="ro,,nosuid"),False),("trailing_option",rec(opts="ro,"),False),
            ("duplicate_ro",good+rec(identity="42 25 8:1"),False),
            ("ambiguous_rw",good+rec(opts="rw",identity="42 25 8:1"),False),
            ("bad_id",rec(identity="bad 25 8:1"),False),("bad_device",rec(identity="41 25 bad"),False),
            ("missing_separator",rec(tail="x ext4 /dev/offline rw"),False),
            ("extra_post_separator",rec(tail="- ext4 /dev/offline rw extra"),False),
            ("truncated",b"41 25 8:1 / "+p.encode()+b"\n",False),
            ("malformed_unrelated",b"bad record\n"+good,False),
            ("empty",b"",False),
        ]
        source=parser_source((ROOT/ENTRY).read_text())
        script="set -euo pipefail\n"+source+"\nif readonly_mount_records \"$1\"; then exit 0; else exit 78; fi\n"
        failures=[]
        for label,raw,expected in rows:
            r=subprocess.run(["docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","1000:0","--entrypoint","/bin/bash",tag,"-c",script,"offline-parser",p],input=raw,capture_output=True,timeout=30)
            if r.returncode!=(0 if expected else 78):failures.append((label,r.returncode))
        self.assertEqual(failures,[])
        print("ACTUAL_ISSUER_IMAGE_BASH_MOUNT_PARSER_20_STRICT_RECORD_CASES",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
