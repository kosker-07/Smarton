"""Source-only pure auth host projection tests; no actual host actions."""
import unittest
from dataclasses import replace
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as m
class Cases(unittest.TestCase):
    def test_exact_auth_only_hba(self):
        h=m._render_hba("10.20.30.4").decode("ascii").splitlines()
        self.assertEqual(h[0],"local smarton smarton_admin peer map=product_test_business_local")
        self.assertEqual(h[1],"local all all reject")
        self.assertEqual(h[2],"hostssl smarton "+",".join(sorted(m.AUTH_ROLES))+" 10.20.30.4/32 scram-sha-256 clientcert=verify-full")
        self.assertEqual(h[3:],["host all all 0.0.0.0/0 reject","host all all ::0/0 reject"])
        self.assertNotIn("requester","\n".join(h))
        with self.assertRaises(ValueError):m._render_hba("10.20.30.4/24")
    def test_actual_paths_hard_hold(self):
        with self.assertRaises(ValueError):m.install_fresh_auth_only_host(work_fd=None,approval_fd=None,signature_fd=None,public_fd=None)
        with self.assertRaises(ValueError):m.restore_fresh_auth_only_host(work_fd=None)
        with self.assertRaises(ValueError):m.observe_fresh_auth_only_material(s=None,binding=None,scratch=None,runtime=None,facts=None,history=None,pre=None,old_tls=None,identity=None,native_policy_sha=None,approval_fd=None,signature_fd=None,public_fd=None,expected_sha=None,expected_public_sha=None)
        with self.assertRaises(ValueError):m.observe_old_native_tls_before_retirement(pre=None,history=None,binding=None,old_identity=None)
        with self.assertRaises(ValueError):m.observe_fresh_auth_restoration(s=None,binding=None,scratch=None,runtime=None,facts=None,projection=None)
    def test_restoration_exact_full_comparison(self):
        parts={"pg_hba.conf":b"hba","client-ca.pem":b"ca","client-crl.pem":b"crl"}
        p=m.AuthOnlyProjection("a","b","c","d","e","app","10.20.30.4","sha256:"+"a"*64,tuple(sorted((k,m.digest(v)) for k,v in parts.items())),m.digest(m.INITIAL_IDENT),"r","c",b"x",b"y",b"z",100,"4"*64,"5"*64)
        args=dict(actual_config=parts,actual_ident=m.INITIAL_IDENT,actual_role_baseline_sha="r",actual_catalogue_sha="c",actual_password_count=19,actual_network_client_count=0,actual_fresh_peer_absent=True)
        self.assertTrue(m.verify_restored_projection(p,**args))
        for field,value in (("actual_config",{**parts,"client-ca.pem":b"changed"}),("actual_password_count",20),("actual_network_client_count",1),("actual_fresh_peer_absent",False),("actual_catalogue_sha","other")):
            with self.assertRaises(ValueError):m.verify_restored_projection(p,**{**args,field:value})
        with self.assertRaises(ValueError):m.verify_restored_projection(replace(p,execution_authorized=True),**args)
    def test_signed_projection_requires_exact_types(self):
        with self.assertRaises(ValueError):m.verify_signed_projection(raw=b"",signature=b"",public=b"",expected_sha="",expected_public_sha="",binding=None,scratch={},phase1=None,facts=None,identity=None,native_policy_sha="",material_raw=b"",app_material_raw=b"",server_ca=b"",client_ca=b"",client_crl=b"",now=0)
    def test_signed_synthetic_projection_and_false_authority_flags(self):
        import time,secrets
        from unittest.mock import patch
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        from internal.runtime.current115_product_test_canonical_binding import parse_binding
        from internal.runtime.current115_product_test_native_identity import compile_realm,parse_approval
        from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS
        from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import MATERIAL_PURPOSE
        from test_current115_product_test_canonical_customer_source import fixture
        from test_current115_product_test_native_precursor_source import user,scope
        now=int(time.time());v,_,_,native,old=fixture()
        scratch=dict.fromkeys(SCRATCH_FIELDS,"synthetic");scratch.update(db_ip=v["business_db_ip"],customer_business_ip=v["customer_business_ip"],private_cidr=v["business_cidr"],reviewer_business_ip="10.234.23.4",cluster_identifier=v["business_cluster"])
        sh=m.sha_scratch(scratch);v.update(scratch_identity_commitment_sha=sh,product_environment_sha=sh)
        raw=m.canonical(v);binding=parse_binding(raw,expected_sha=m.digest(raw),native=native,identity=old,expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=sh,now=now)
        customer,reviewer=user("customer"),user("reviewer")
        realm=compile_realm(customer=customer,reviewer=reviewer,customer_secret=secrets.token_urlsafe(32),reviewer_secret=secrets.token_urlsafe(32))
        f=scope(customer,reviewer,realm,now)|dict(identity_db_cluster="2234567890123456790",db_cidr="10.234.30.0/28",ui_cidr="10.234.31.0/28",db_ip="10.234.30.2",issuer_db_ip="10.234.30.3",issuer_ui_ip="10.234.31.2",app_ui_ip="10.234.31.3")
        fr=m.canonical(f);fresh=parse_approval(fr,expected_sha=m.digest(fr),now=now)
        phase=m.PhaseOne("a"*64,binding.digest,"a01",(now+100)*1000000)
        retired=m.PhaseOneRetiredObservation(phase,"b"*64,"c"*64)
        initial={k:m.digest(k.encode()) for k in m.CONFIG_NAMES}
        facts=m.RetiredPhaseOneFacts(retired,tuple(sorted(initial.items())),m.digest(m.INITIAL_IDENT),"d"*64,"e"*64,(),(),(),(),(),(),())
        key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        server,ca,crl=b"synthetic-server",b"synthetic-fresh-ca",b"synthetic-fresh-crl"
        policy="f"*64;until=now+60
        material=m.canonical(dict(purpose=MATERIAL_PURPOSE,binding_sha=binding.digest,phase1_commitment=phase.commitment,identity_approval_sha=fresh.digest,native_policy_sha=policy,expires_at=until,db_ca_sha=m.digest(server),client_issuer_dn="/CN="+m.CLIENT_CN,roles={r:dict(cert_sha="1"*64,key_sha="2"*64,password_sha="3"*64) for r in m.AUTH_ROLES}))
        app_material=m.canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_APP_MATERIAL_V1",files={}))
        data=dict(purpose=m.PURPOSE,binding_sha=binding.digest,scratch_sha=sh,phase1_commitment=phase.commitment,original_deadline_us=phase.deadline_us,fresh_identity_sha=fresh.digest,native_policy_sha=policy,material_sha=m.digest(material),app_material_sha=m.digest(app_material),peer_ip=v["customer_business_ip"],peer_image_id="sha256:"+"1"*64,server_ca_sha=m.digest(server),client_ca_sha=m.digest(ca),client_crl_sha=m.digest(crl),old_client_spki="4"*64,root_public_sha=m.digest(public),initial_hashes=initial,initial_ident_sha=facts.initial_ident_sha,role_baseline_sha=facts.role_baseline_sha,catalogue_sha=facts.catalogue_sha,expires_at=until,fixture_only=True,auth_only=True,execution_authorized=False,requester_authorized=False,start_authorized=False,provider_authorized=False,production_authorized=False)
        def verify(value=None,**changes):
            raw=m.canonical(data if value is None else value)
            args=dict(raw=raw,signature=key.sign(m.DOMAIN+raw),public=public,expected_sha=m.digest(raw),expected_public_sha=m.digest(public),binding=binding,scratch=scratch,phase1=phase,facts=facts,identity=fresh,native_policy_sha=policy,material_raw=material,app_material_raw=app_material,server_ca=server,client_ca=ca,client_crl=crl,now=now)
            return m.verify_signed_projection(**(args|changes))
        # Certificate proof is verified separately by the exact existing CA
        # validator. This source test uses mocked SPKI observations only.
        with patch.object(m,"_server_ca",return_value="5"*64),patch.object(m,"root_client_ca",return_value="6"*64):
            result=verify()
            self.assertFalse(result.execution_authorized);self.assertEqual(result.roles,m.AUTH_ROLES)
            self.assertEqual(result.app_material_sha,m.digest(app_material))
            self.assertEqual(result.old_client_spki,data['old_client_spki']);self.assertEqual(result.server_ca_sha,data['server_ca_sha'])
            for flag in ("execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized"):
                with self.subTest(flag=flag),self.assertRaises(ValueError):verify(data|{flag:True})
            for changes in (dict(phase1=replace(phase,execution_authorized=True),facts=replace(facts,phase1=replace(retired,phase1=replace(phase,execution_authorized=True)))),dict(facts=replace(facts,phase1=replace(retired,execution_authorized=True))),dict(identity=old),dict(app_material_raw=b"wrong"),dict(app_material_raw=material)):
                with self.assertRaises(ValueError):verify(**changes)
            for field,bad in (("app_material_sha",m.digest(material)),("app_material_sha","7"*64),("old_client_spki","6"*64),("peer_ip",scratch["db_ip"]),("original_deadline_us",phase.deadline_us+1),("fresh_identity_sha",old.digest),("expires_at",now+121)):
                with self.subTest(field=field),self.assertRaises(ValueError):verify(data|{field:bad})
        # Companion parser and independent retained public history file exactness.
        from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import parse_app_material
        from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
        from tests.deploy.current115_product_test_phase2_child_runtime_locator import PreRetirementObservation,OwnedWork
        from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation
        from pathlib import Path
        fp=(("kid","9"*64),);tls=tuple((k,old.record()[k],format(i+20,"064x")) for i,k in enumerate(("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha")))
        hist=PublicHistory(OldPublicCustodyObservation(binding.digest,sh,"1"*64,"2"*64,"3"*64,"4"*64,"5"*64,()),now-1,v["expires_at"],(1,2),("123456abcdef","1"*64,"2"*64,"sha256:"+"3"*64),NativePublicHistory(old.digest,v["native_key_policy_sha"],"6"*64,fp,(3,4)),old_public_expiry=now+90)
        pre=PreRetirementObservation(OwnedWork(9,Path("/tmp/business"),(1,2)),hist,phase,Path("/tmp/smarton-product-native-123456abcdef"),(3,4),(),(),None,(),True)
        self.assertIsNone(m._typed_pre_history(pre,hist,binding))
        for bad in (replace(pre,native_inode=(1,2)),replace(pre,native_root=Path("/tmp/wrong")),replace(pre,execution_authorized=True)):
            with self.assertRaises(ValueError):m._typed_pre_history(bad,hist,binding)
        capture=m.OldNativeTlsCapture(binding.digest,phase.commitment,old.digest,(3,4),now-1,now,tls)
        exact_facts=replace(facts,old_key_fingerprints=fp)
        fixed={n:b"synthetic" for n in m.APP_MATERIAL_FILES}
        fixed.update({"historical-binding.json":binding.raw,"historical-identity.json":old.raw,"old-key-fingerprints.json":m.canonical([list(x) for x in fp]),"old-tls-fingerprints.json":m.canonical([list(x) for x in tls]),"phase1.json":m.canonical(dict(commitment=phase.commitment,binding_sha=phase.binding_sha,a01_job=phase.a01_job,deadline_us=phase.deadline_us,execution_authorized=False))})
        signed=(b"synthetic-scope",b"synthetic-signature",b"synthetic-public")
        def compare_app(files,historical_capture_time=now-1):
            manifest=m.canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_APP_MATERIAL_V1",binding_sha=binding.digest,phase1_commitment=phase.commitment,old_identity_approval_sha=old.digest,old_native_policy_sha=v["native_key_policy_sha"],old_public_until=now+90,historical_capture_time=historical_capture_time,fresh_identity_approval_sha=fresh.digest,fresh_native_policy_sha=policy,expires_at=until,files={k:m.digest(x) for k,x in files.items()}))
            record=parse_app_material(manifest,expected_sha=m.digest(manifest),binding=binding,phase1=phase,identity=fresh,native_policy_sha=policy,old_public_until=now+90,historical_capture_time=now-1,expires_at=until)
            data=files|dict(zip(("auth-scope.json","auth-scope.sig","auth-scope-public.key"),signed))|{"app-material.json":manifest}
            with patch.object(m,"_inventory",return_value=("same",)),patch.object(m,"_stable_material_file",side_effect=lambda fd,name,*args:data[name]):
                return m._observe_staged_app(9,Path("/tmp/synthetic"),manifest=manifest,record=record,signed=signed,facts=exact_facts,old_tls=capture)
        self.assertEqual(compare_app(fixed),("same",))
        with self.assertRaises(ValueError):compare_app(fixed,historical_capture_time=now-2)
        for name in ("old-key-fingerprints.json","old-tls-fingerprints.json","phase1.json"):
            with self.assertRaises(ValueError):compare_app(fixed|{name:m.canonical({"wrong":True})})
    def test_distinct_actual_leaf_chain_and_key(self):
        from datetime import datetime,timezone,timedelta
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
        from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
        now=datetime.now(timezone.utc); ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        role_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);other_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=lambda x:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,x)])
        ca_name=name(m.CLIENT_CN)
        ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(11).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(ca_key,hashes.SHA256())
        def leaf(role,key,ekus,signer=ca_key):
            return x509.CertificateBuilder().subject_name(name(role)).issuer_name(ca_name).public_key(key.public_key()).serial_number(12).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.ExtendedKeyUsage(ekus),critical=False).sign(signer,hashes.SHA256()).public_bytes(Encoding.PEM)
        ca_raw=ca.public_bytes(Encoding.PEM);key_raw=role_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())
        role="session_issuer";crt=leaf(role,role_key,[ExtendedKeyUsageOID.CLIENT_AUTH])
        result=m._verify_auth_leaf(role=role,cert_raw=crt,key_raw=key_raw,client_ca=ca_raw,now=int(now.timestamp()))
        self.assertEqual(result[0],12);self.assertTrue(m.hex64(result[1]))
        for bad in (leaf("customer_strategy_requester",role_key,[ExtendedKeyUsageOID.CLIENT_AUTH]),leaf(role,other_key,[ExtendedKeyUsageOID.CLIENT_AUTH]),leaf(role,role_key,[ExtendedKeyUsageOID.SERVER_AUTH]),leaf(role,role_key,[ExtendedKeyUsageOID.CLIENT_AUTH],signer=other_key)):
            with self.assertRaises(Exception):m._verify_auth_leaf(role=role,cert_raw=bad,key_raw=key_raw,client_ca=ca_raw,now=int(now.timestamp()))
    def test_material_file_named_inode_rebind_holds(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        import stat
        def row(ino):
            return SimpleNamespace(st_dev=7,st_ino=ino,st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o400,st_nlink=1,st_size=3,st_mtime_ns=10,st_ctime_ns=11)
        for before,after,accepted in ((row(3),row(3),True),(row(4),row(3),False),(row(3),row(4),False)):
            with patch.object(m.os,"stat",side_effect=[before,after]),patch.object(m.os,"open",return_value=55),patch.object(m.os,"fstat",return_value=row(3)),patch.object(m.os,"pread",return_value=b"abc"),patch.object(m.os,"close") as close:
                if accepted:self.assertEqual(m._stable_material_file(9,"client-ca.pem",65536,0,0,0o400),b"abc")
                else:
                    with self.assertRaises(ValueError):m._stable_material_file(9,"client-ca.pem",65536,0,0,0o400)
                close.assert_called_once_with(55)
if __name__=="__main__":unittest.main()
