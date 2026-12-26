"""Dormant fixed public locator source/local nonsecret FD tests only."""
import inspect,os,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
from tests.deploy import current115_product_test_phase2_child_runtime_locator as m
from tests.deploy import current115_product_test_post_start_a01 as post
class Cases(unittest.TestCase):
    def test_exact_inherited_native_labels_signed_business_union(self):
        work=m.OwnedWork(-1,m.Path("/tmp/smarton-prospective115-"+"c"*12+"-abcdefgh")/("smarton-product-business-"+"b"*12),(1,2))
        prefix=work.path.name;token="a"*12;image="sha256:"+"f"*64
        h={"scratch_token":"b"*12,"peers":{role:{"name":prefix+suffix,"container_id":str(i)*64,"image_id":image} for i,(role,suffix) in enumerate((("customer","-customer"),("start","-start-client"),("a01","-a01-client")),1)}}
        a={"customer_container_id":"1"*64,"customer_image_id":image,"reviewer_container_id":"4"*64,"reviewer_image_id":image}
        expected,business=m._expected_old_native_resources(work,token,a,h)
        self.assertIsInstance(expected,frozenset);self.assertEqual(len(expected),15)
        self.assertEqual(set(business),{prefix+x for x in ("-customer","-start-client","-a01-client","-reviewer")})
        self.assertEqual({n for k,n in expected if k=="container"},set(business)|{"smarton-product-native-"+token+"-db","smarton-product-native-"+token+"-issuer"})
        items={("container",name):{"Name":"/"+name,"Id":cid,"Image":img,"Config":{"Labels":{m.LABEL:token,m.BUSINESS_LABEL:"b"*12}}} for name,(cid,img) in business.items()}
        self.assertIs(m._verify_inherited_business_resources(items,business,token,"b"*12),True)
        import copy
        for key,value in (("Name","/foreign"),("Id","9"*64),("Image","sha256:"+"9"*64),("Config",{"Labels":{m.LABEL:"c"*12,m.BUSINESS_LABEL:"b"*12}}),("Config",{"Labels":{m.LABEL:token,m.BUSINESS_LABEL:"c"*12}})):
            changed=copy.deepcopy(items);changed[("container",prefix+"-reviewer")][key]=value
            with self.assertRaises(ValueError):m._verify_inherited_business_resources(changed,business,token,"b"*12)
        wrong=copy.deepcopy(h);wrong["peers"]["start"]["name"]=prefix+"-unknown"
        with self.assertRaises(ValueError):m._expected_old_native_resources(work,token,a,wrong)
        wrong=copy.deepcopy(h);wrong["peers"]["extra"]={}
        with self.assertRaises(ValueError):m._expected_old_native_resources(work,token,a,wrong)
        wrong_a=dict(a,customer_container_id="9"*64)
        with self.assertRaises(ValueError):m._expected_old_native_resources(work,token,wrong_a,h)

    def test_archived_login_null_connect_exact_signed_start_baseline(self):
        names=sorted(m.START_ROLES|m.A01_ROLES)
        original=[[name,True,name!="browser_session_runtime",name=="browser_session_runtime"]+[False]*6+[0,0] for name in names]
        baseline=m.digest(m.canonical(original))
        actual=[list(r) for r in original]
        for r in actual:
            if r[0] in m.START_ROLES:r[2:4]=[False,True]
        self.assertIs(m._verify_start_role_vector(actual,baseline),True)
        start=next(i for i,r in enumerate(actual) if r[0] in m.START_ROLES)
        dormant=next(i for i,r in enumerate(actual) if r[0] in m.A01_ROLES and r[0]!="browser_session_runtime")
        browser=next(i for i,r in enumerate(actual) if r[0]=="browser_session_runtime")
        for row,col,value in ((start,1,False),(start,2,True),(start,3,False),(dormant,1,False),(dormant,2,False),(dormant,3,True),(dormant,4,True),(dormant,8,True),(dormant,9,True),(dormant,10,1),(start,11,1),(browser,11,1)):
            wrong=[list(r) for r in actual];wrong[row][col]=value
            with self.subTest(row=row,col=col):
                with self.assertRaises(ValueError):m._verify_start_role_vector(wrong,baseline)
        with self.assertRaises(ValueError):m._verify_start_role_vector(actual,"0"*64)
        with self.assertRaises(ValueError):m._verify_start_role_vector(actual[:-1],baseline)
        # A LOGIN value is not itself an admission decision; an untouched
        # canonical role may have a different original value ONLY if the
        # exact independently signed original vector also has that value.
        changed_old=[list(r) for r in original];changed_old[dormant][1]=False
        unchanged_dormant=[list(r) for r in actual];unchanged_dormant[dormant][1]=False
        self.assertIs(m._verify_start_role_vector(unchanged_dormant,m.digest(m.canonical(changed_old))),True)
        with patch.object(m,"temporary_role_state",return_value=actual),patch.object(m,"read_only",return_value=str(19+len(m.START_ROLES))) as read:
            m._before_start_roles("synthetic-runtime",baseline)
            read.assert_called_once_with("synthetic-runtime","SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")
            read.return_value="19"
            with self.assertRaises(ValueError):m._before_start_roles("synthetic-runtime",baseline)

    def test_exact_local_readonly_dirfd_and_public_allowlist(self):
        with tempfile.TemporaryDirectory(prefix="smarton-prospective115-"+"a"*12+"-",dir="/tmp") as td:
            parent=Path(td);parent.chmod(0o700);work=parent/("smarton-product-business-"+"b"*12);work.mkdir(mode=0o700)
            p=work/"binding.json";p.write_bytes(b"public synthetic");p.chmod(0o400)
            fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                locator=m._resolve_work(fd)
                self.assertEqual(locator.path,work)
                self.assertEqual(m._read_fixed(locator,"binding.json"),b"public synthetic")
                with self.assertRaises(ValueError):m._read_fixed(locator,"reviewer-plan.json")
                with self.assertRaises(ValueError):m._read_fixed(locator,"../binding.json")
                (work/"scratch.json").symlink_to(p)
                with self.assertRaises(OSError):m._read_fixed(locator,"scratch.json")
                work.rename(parent/"moved")
                with self.assertRaises((ValueError,OSError)):m._read_fixed(locator,"binding.json")
            finally:os.close(fd)
    def test_exact_phase1_public_invariants_unchanged_non_authorizing(self):
        from tests.deploy.test_current115_product_test_post_start_a01 import Cases as PhaseFixture
        f=PhaseFixture(methodName="test_exact_five_planned_original_deadline_no_authority");f.setUp()
        old=post.verify_phase1(f.rows,binding=f.binding,now=f.now,expected_deadline_us=f.deadline)
        new=post._verify_phase1_public_record(f.rows,b=f.binding.record(),binding_sha=f.binding.digest,now=f.now,expected_deadline_us=f.deadline)
        self.assertEqual(old,new);self.assertFalse(new.execution_authorized)
        with self.assertRaises(ValueError):post._verify_phase1_public_record(f.rows,b=f.binding.record(),binding_sha=f.binding.digest,now=f.now,expected_deadline_us=f.deadline+1)
        with self.assertRaises(ValueError):post.verify_phase1(f.rows,binding=f.binding.record(),now=f.now,expected_deadline_us=f.deadline)
    def test_fixed_public_browser_no_plan_bytes_and_actual_retirement_source(self):
        with self.assertRaises(ValueError):m.gate()
        with self.assertRaises(ValueError):m.capture_child_locator(work_fd=3,read_barrier_fd=4,write_barrier_fd=5)
        browser=inspect.getsource(m._browser_public)
        self.assertIn("plan.lstat()",browser);self.assertIn('proc/"cmdline"',browser)
        self.assertNotIn("plan.read_bytes()",browser);self.assertNotIn("open(plan",browser)
        self.assertIn("plan_hash_recomputed:bool=False",inspect.getsource(m._BrowserPublicObservation))
        pre=inspect.getsource(m._observe_start_before_retirement);after=inspect.getsource(m._observe_retired)
        self.assertIn("_phase1(runtime,b,history.public.binding_sha)",pre)
        for text in ("_label_inventory","_container_ids","_lock_present","_hashes(_read_config","temporary_role_state","catalogue_fingerprint","rolpassword IS NOT NULL","client_addr IS NOT NULL","INITIAL_IDENT","_phase1(runtime,b,pre.history.public.binding_sha,pre.phase1)"):
            self.assertIn(text,after)
        self.assertNotIn("set_config",after);self.assertNotIn("flock",after)

    def test_old_history_link_full_public_config_and_fixed_start_seam(self):
        old=inspect.getsource(m._old_native)
        for text in ("history.native_public","historical.work_inode","historical.public_map_sha","historical.public_spki","historical.dual_policy_sha","_app(business_token","reviewer_state_dev","db_observation(policy)","issuer-tls-key","exact_network"):
            if text=="issuer-tls-key":self.assertNotIn(text,old)
            else:self.assertIn(text,old)
        self.assertNotIn("parse_witness",old);self.assertNotIn("sqlite3",old)
        self.assertNotIn('_read_fixed(native,"realm.json"',old);self.assertNotIn('protected_read(root/"realm.json"',old)
        scope=inspect.getsource(m._runtime)
        self.assertIn("_relay_peer(item,peer,h[\"network_name\"],retirement=True)",scope)
        self.assertIn("approval_mount_sha",scope)
        cfg=inspect.getsource(m._verify_start_config)
        for text in ("_render_hba(customer,start,a01,INITIAL)","_render_hba(customer,start,a01,START)","not roles&A01_ROLES","initial_hashes","root_client_ca","customer_ca+start_ca","customer_crl+start_crl"):
            self.assertIn(text,cfg)
        self.assertIn("_verify_start_config(work,sc,h,a)",inspect.getsource(m._observe_start_before_retirement))
        with self.assertRaises(ValueError):m.observe_child_start_current(3,None)
    def test_fixed_nested_public_path_no_private_key(self):
        with tempfile.TemporaryDirectory(prefix="smarton-prospective115-"+"c"*12+"-",dir="/tmp") as td:
            parent=Path(td);parent.chmod(0o700);work=parent/("smarton-product-business-"+"d"*12);work.mkdir(mode=0o700);runtime=work/"runtime";runtime.mkdir(mode=0o700)
            p=runtime/"server-ca.pem";p.write_bytes(b"public synthetic ca");p.chmod(0o400)
            fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                locator=m._resolve_work(fd)
                self.assertEqual(m._phase_public(locator,("runtime",),"server-ca.pem"),b"public synthetic ca")
                with self.assertRaises(ValueError):m._phase_public(locator,("runtime",),"server.key")
                with self.assertRaises(ValueError):m._phase_public(locator,("..",),"server-ca.pem")
            finally:os.close(fd)
