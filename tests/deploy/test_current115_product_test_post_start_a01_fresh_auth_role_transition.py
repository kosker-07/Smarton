"""Synthetic in-memory source tests only; no PG, secrets or host writes."""
import unittest,base64
from dataclasses import replace
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_role_transition as m
from tests.deploy.current115_product_test_post_start_a01_fresh_auth_host import AuthOnlyProjection

def projection():
    return AuthOnlyProjection("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64,"10.1.2.3","sha256:"+"1"*64,(),"1"*64,"2"*64,"3"*64,b"hba",b"ca",b"crl",100,"4"*64,"5"*64)
def fake_verifiers(offset):
    b64=lambda v:base64.b64encode(v).decode("ascii")
    return {r:"SCRAM-SHA-256$4096:"+b64(bytes([i+offset])*16)+"$"+b64(bytes([i+offset])*32)+":"+b64(bytes([i+offset+10])*32) for i,r in enumerate(m.ROLES)}
def baseline(p,values):
    return m.RoleCredentialBaseline(m._scope(p),"6"*64,p.catalogue_sha,"7"*64,m._exact_verifier_hashes(values),19,0)
class Cases(unittest.TestCase):
    def test_four_role_exact_sealed_and_tamper(self):
        p=projection();old=fake_verifiers(1);b=baseline(p,old);key=b"x"*32
        sealed=m.seal_synthetic_fixture(p,b,old_verifiers=old,key=key,nonce=b"n"*12)
        self.assertTrue(m.verify_sealed_synthetic_fixture(p,b,sealed,key=key))
        self.assertTrue(all(v.encode("ascii") not in sealed.ciphertext for v in old.values()))
        for s,k in ((replace(sealed,ciphertext=sealed.ciphertext[:-1]+bytes([sealed.ciphertext[-1]^1])),key),(sealed,b"y"*32),(replace(sealed,execution_authorized=True),key)):
            with self.assertRaises(ValueError):m.verify_sealed_synthetic_fixture(p,b,s,key=k)
        for bad in ({**old,"requester":"fake"},{**old,m.ROLES[0]:"md5bad"}):
            with self.assertRaises(ValueError):m.seal_synthetic_fixture(p,b,old_verifiers=bad,key=key,nonce=b"m"*12)
    def test_exact_restoration_and_non_target_drift(self):
        p=projection();old=baseline(p,fake_verifiers(1));fresh=baseline(p,fake_verifiers(8));h=fresh.target_verifier_hashes
        self.assertTrue(m.verify_transition(p,old,fresh,fresh_target_hashes=h,restored=False))
        self.assertTrue(m.verify_transition(p,old,old,fresh_target_hashes=h,restored=True))
        for bad in (fresh,replace(old,password_count=18),replace(old,network_clients=1),replace(old,other_verifiers_sha="8"*64),replace(old,role_flags_sha="9"*64),replace(old,catalogue_sha="9"*64),replace(old,execution_authorized=True)):
            with self.assertRaises(ValueError):m.verify_transition(p,old,bad,fresh_target_hashes=h,restored=True)
        with self.assertRaises(ValueError):m.verify_transition(p,old,old,fresh_target_hashes=old.target_verifier_hashes,restored=True)
        swapped=tuple((r,old.target_verifier_hashes[(i+1)%4][1]) for i,r in enumerate(m.ROLES))
        duplicate=tuple((r,h[0][1]) for r in m.ROLES)
        for invalid in (swapped,duplicate):
            with self.assertRaises(ValueError):m.verify_transition(p,old,replace(fresh,target_verifier_hashes=invalid),fresh_target_hashes=invalid,restored=False)
    def test_preseed_generated_exact_four_and_hash_only_custody(self):
        from unittest.mock import patch
        import base64
        # Fresh synthetic material only; no existing passwords/verifiers.
        with patch.object(m.secrets,"token_urlsafe",side_effect=[chr(65+i)*64 for i in range(4)]),patch.object(m.secrets,"token_bytes",side_effect=[bytes([i+1])*16 for i in range(4)]+[b"k"*32,b"n"*12]):
            setup,custody,key=m.prepare_synthetic_preseed_fixture(scratch_token="123456abcdef")
        self.assertEqual(tuple(r[0] for r in setup.roles),m.ROLES)
        self.assertEqual(len({r[1] for r in setup.roles}),4)
        generated={r:v for r,p,v in setup.roles}
        # Independently recompute each synthetic verifier's stored key.
        import hashlib,hmac
        for role,password,verifier in setup.roles:
            _,params,keys=verifier.split(chr(36));iterations,salt=params.split(':');stored,server=keys.split(':')
            salted=hashlib.pbkdf2_hmac('sha256',password.encode('ascii'),base64.b64decode(salt),int(iterations))
            self.assertEqual(base64.b64decode(stored),hashlib.sha256(hmac.digest(salted,b'Client Key','sha256')).digest())
            self.assertEqual(base64.b64decode(server),hmac.digest(salted,b'Server Key','sha256'))
        self.assertEqual(m._exact_verifier_hashes(generated),custody.verifier_hashes)
        self.assertTrue(m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=custody.verifier_hashes))
        self.assertTrue(all(p.encode("ascii") not in custody.ciphertext and v.encode("ascii") not in custody.ciphertext for r,p,v in setup.roles))
        for bad in (replace(custody,scratch_token="abcdef123456"),replace(custody,ciphertext=custody.ciphertext[:-1]+bytes([custody.ciphertext[-1]^1])),replace(custody,execution_authorized=True)):
            with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=bad,key=key,actual_target_hashes=custody.verifier_hashes)
        with self.assertRaises(ValueError):m.verify_preseeded_original(scratch_token="123456abcdef",custody=custody,key=key,actual_target_hashes=tuple((r,"a"*64) for r in m.ROLES))
        with self.assertRaises(ValueError):m.seed_original_synthetic_auth_roles(s=None,root=None,project=None,db=None,creds=None)
    def test_fixed_seed_stdin_hash_only_and_no_archive_on_drift(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from pathlib import Path
        import json
        with patch.object(m.secrets,"token_urlsafe",side_effect=[chr(65+i)*64 for i in range(4)]),patch.object(m.secrets,"token_bytes",side_effect=[bytes([i+1])*16 for i in range(4)]+[b"k"*32,b"n"*12]):
            setup,custody,key=m.prepare_synthetic_preseed_fixture(scratch_token="123456abcdef")
        db="a"*64
        with patch.object(m,"gate"),patch.object(m,"_seed_owned_source",return_value=True),patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=b"SEED_OK\n")) as run:
            self.assertTrue(m._seed_apply(s=None,root=None,project=None,db=db,setup=setup))
            argv=run.call_args.args[0];script=run.call_args.kwargs["input"]
            self.assertEqual(argv[-2:],["-f","-"]);self.assertNotIn("-c",argv)
            self.assertEqual(script.count(b"ALTER ROLE "),4)
            for role,password,verifier in setup.roles:
                self.assertIn(("ALTER ROLE "+role+" PASSWORD '"+verifier+"';").encode("ascii"),script)
                self.assertNotIn(password.encode("ascii"),script);self.assertNotIn(verifier," ".join(argv))
            self.assertIn(b"log_min_error_statement",script);self.assertIn(b"BEGIN;",script);self.assertIn(b"COMMIT;",script)
            self.assertIn(b"smarton_openai_a14_corrected_dormant_prospective_boundary.journal",script);self.assertIn(b"m.member=pg_authid.oid OR m.roleid=pg_authid.oid",script)
        target=[list(x) for x in custody.verifier_hashes]
        payload={"quiet":True,"count":19,"target":target,"others":"1"*64,"flags":"2"*64,"catalogue":"3"*64}
        with patch.object(m,"gate"),patch.object(m,"_seed_owned_source",return_value=True),patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=json.dumps(payload).encode("ascii"))) as run:
            observed=m._seed_readback(s=None,root=None,project=None,db=db)
            self.assertEqual(observed,(custody.verifier_hashes,"1"*64,"2"*64,"3"*64))
            q=run.call_args.kwargs["input"]
            self.assertIn(b"BEGIN READ ONLY",q);self.assertIn(b"sha256(convert_to(rolpassword",q);self.assertNotIn(b"ALTER ROLE",q)
        s=SimpleNamespace(work=Path("/synthetic"),token="123456abcdef")
        others={str(i):"untouched" for i in range(15)}
        creds={"version":1,"clusterNonce":"fixture-only","passwords":others|{r:"old-placeholder" for r in m.ROLES}}
        old=(tuple((r,format(i+10,"064x")) for i,r in enumerate(m.ROLES)),"1"*64,"2"*64,"3"*64)
        # Exact successful synthetic source flow before archive.
        with patch.object(m,"gate"),patch.object(m,"_seed_owned_source",return_value=True),patch.object(m,"_seed_readback",side_effect=[old,old,observed]),patch.object(m,"prepare_synthetic_preseed_fixture",return_value=(setup,custody,key)),patch.object(m,"_seed_marker",return_value=True),patch.object(m,"_seed_apply",return_value=True):
            self.assertEqual(m.seed_original_synthetic_auth_roles(s=s,root=None,project=None,db=db,creds=creds),(custody,key))
        self.assertEqual({r:creds["passwords"][r] for r in others},others)
        self.assertEqual({r:creds["passwords"][r] for r in m.ROLES},{r:p for r,p,v in setup.roles})
        old_creds={"version":1,"clusterNonce":"fixture-only","passwords":others|{r:"old-placeholder" for r in m.ROLES}}
        # Non-target drift refuses output and leaves caller creds untouched.
        drift=(observed[0],"9"*64,observed[2],observed[3])
        with patch.object(m,"gate"),patch.object(m,"_seed_owned_source",return_value=True),patch.object(m,"_seed_readback",side_effect=[old,old,drift]),patch.object(m,"prepare_synthetic_preseed_fixture",return_value=(setup,custody,key)),patch.object(m,"_seed_marker",return_value=True),patch.object(m,"_seed_apply",return_value=True):
            with self.assertRaisesRegex(RuntimeError,"do not archive"):m.seed_original_synthetic_auth_roles(s=s,root=None,project=None,db=db,creds=old_creds)
        self.assertEqual({r:old_creds["passwords"][r] for r in m.ROLES},{r:"old-placeholder" for r in m.ROLES})
    def test_seed_once_marker_uses_directory_fd_and_fsync(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from pathlib import Path
        import stat
        from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
        custody=m.SyntheticPreseedCustody("123456abcdef",tuple((r,format(i+10,"064x")) for i,r in enumerate(m.ROLES)),b"n"*12,b"opaque")
        raw=m.canonical(dict(purpose="SMARTON_FRESH_AUTH_PRESEED_ONCE_V1",source_id="a"*64,scratch_token=custody.scratch_token,verifier_hashes=[list(x) for x in custody.verifier_hashes],execution_authorized=False))
        row=lambda ino,size:SimpleNamespace(st_dev=5,st_ino=ino,st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o400,st_nlink=1,st_size=size)
        base=(1,2,0,0,stat.S_IFDIR|0o700,1,0,0,0)
        for inode,accepted in ((3,True),(4,False)):
            with patch.object(m,"gate"),patch.object(host,"_protected_dir",return_value=7),patch.object(host,"_directory_identity",return_value=base),patch.object(m.os,"open",return_value=8) as op,patch.object(m.os,"fstat",side_effect=[row(3,0),row(3,len(raw))]),patch.object(m.os,"stat",return_value=row(inode,len(raw))),patch.object(m.os,"write",return_value=len(raw)),patch.object(m.os,"fsync") as sync,patch.object(m.os,"close"):
                if accepted:
                    self.assertTrue(m._seed_marker(Path("/synthetic"),"a"*64,custody))
                    self.assertEqual([x.args[0] for x in sync.call_args_list],[8,7])
                else:
                    with self.assertRaises(ValueError):m._seed_marker(Path("/synthetic"),"a"*64,custody)
                self.assertEqual(op.call_args.kwargs["dir_fd"],7)
                self.assertTrue(op.call_args.args[1]&m.os.O_EXCL)
    def test_runtime_transition_and_restore_only_preseed_custody_mock(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        p=projection()
        with patch.object(m.secrets,"token_urlsafe",side_effect=[chr(65+i)*64 for i in range(4)]),patch.object(m.secrets,"token_bytes",side_effect=[bytes([i+1])*16 for i in range(4)]+[b"k"*32,b"n"*12]):
            setup,custody,key=m.prepare_synthetic_preseed_fixture(scratch_token="123456abcdef")
        old=baseline(p,{r:v for r,pw,v in setup.roles});new_values=fake_verifiers(8);fresh=baseline(p,new_values)
        context={"s":SimpleNamespace(token="123456abcdef"),"projection":p}
        with patch.object(m,"gate"),patch.object(m,"_runtime_role_guard",return_value="a"*64),patch.object(m,"_runtime_role_readback",side_effect=[old,fresh]),patch.object(m,"_fresh_generated_values",return_value=new_values),patch.object(m,"_runtime_role_apply",return_value=True) as apply:
            result=m.install_fresh_auth_role_credentials(context=context,preseed_custody=custody,preseed_key=key)
            self.assertEqual(result,(old,fresh,fresh.target_verifier_hashes));self.assertEqual(apply.call_args.kwargs["expected_before"],old.target_verifier_hashes)
        with patch.object(m,"gate"),patch.object(m,"_require_exact_fresh_auth_cleanup"),patch.object(m,"_runtime_role_guard",return_value="a"*64),patch.object(m,"_runtime_role_readback",side_effect=[fresh,old]),patch.object(m,"_runtime_role_apply",return_value=True) as apply:
            self.assertEqual(m.restore_fresh_auth_role_credentials(context=context,preseed_custody=custody,preseed_key=key,original=old,fresh_target_hashes=fresh.target_verifier_hashes),old)
            self.assertEqual(m._exact_verifier_hashes(apply.call_args.kwargs["values"]),old.target_verifier_hashes)
    def test_restore_cleanup_gate_precedes_any_runtime_observation_or_write(self):
        from unittest.mock import patch
        # Even if future transaction gate were reviewed, the independent
        # exact reaped browser/app revocation proof must still precede I/O.
        with patch.object(m,"gate"),patch.object(m,"_runtime_role_guard") as guard,patch.object(m,"_runtime_role_readback") as read,patch.object(m,"_runtime_role_apply") as write,patch.object(m,"verify_preseeded_original") as custody:
            with self.assertRaisesRegex(ValueError,"exact cleanup proof HOLD"):
                m.restore_fresh_auth_role_credentials(context=None,preseed_custody=None,preseed_key=None,original=None,fresh_target_hashes=None)
            guard.assert_not_called();read.assert_not_called();write.assert_not_called();custody.assert_not_called()
    def test_actual_paths_hold(self):
        with self.assertRaises(ValueError):m.install_fresh_auth_role_credentials(context=None,preseed_custody=None,preseed_key=None)
        with self.assertRaises(ValueError):m.restore_fresh_auth_role_credentials(context=None,preseed_custody=None,preseed_key=None,original=None,fresh_target_hashes=None)
if __name__=="__main__":unittest.main()
