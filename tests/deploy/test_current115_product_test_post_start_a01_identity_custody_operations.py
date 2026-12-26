"""Mock-only operation ordering; no actual key, signature, inode or file."""
import unittest
from contextlib import ExitStack,contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import test_current115_product_test_post_start_a01_identity_custody as fixture_module
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as m

class FakeKey:
    def __init__(self,public,events):self.public=public;self.events=events
    def public_key(self):return self
    def public_bytes(self,*_):return self.public
    def private_bytes(self,*_):return b"p"*32
    def sign(self,value):
        self.events.append("sign-instruction" if value.startswith(m.child.INSTRUCTION_DOMAIN) else "sign-scope")
        return b"s"*64

class Harness:
    def __init__(self,stack,*,stopped=False):
        self.events=[];self.work_files={};self.files={}
        f=fixture_module.Cases();f.setUp();self.f=f
        self.work=m.DirectoryIdentity(Path("/tmp/synthetic"),1,2);self.owned=m.DirectoryIdentity(m.custody.CUSTODY,3,4)
        self.before=m.provenance.BeforeInstructionObservation(f.intent,SimpleNamespace(deadline_us=f.common["original_deadline_us"]),object(),
            SimpleNamespace(expires_at=f.now+110),m.canonical(f.common),f.scope_commitment)
        self.retired=SimpleNamespace(old_public=f.old)
        self.owner_record=dict(intent_sha=f.intent.intent_sha,recipe_sha=f.intent.recipe_sha,scope_commitment_sha=f.scope_commitment)
        self.kw=dict(s=None,binding=None,scratch=None,runtime=None,retired=self.retired,native=None,intent_fd=7,intent_pin_fd=8)
        self.key=FakeKey(f.public,self.events)
        self.fail_write=None;self.fail_retire=False;self.fail_observe=False
        self.work_files[m.provenance.PREPARE_MARKER_NAME]=b"prior" if stopped else None
        if not stopped:self.work_files.clear()
        if stopped:
            self.work_files[m.OWNER_RECORD]=b"owned"
            self.files=dict.fromkeys(m.custody.INSTRUCTION_ISSUED,b"dummy")
            self.files.update({"identity-public.key":f.public,"identity-private.key":b"p"*32,
                "identity-instruction.json":f.ins_raw,"identity-instruction.sig":f.ins_sig})
        def mock(target,name,**kw):return stack.enter_context(patch.object(target,name,**kw))
        self.mock=mock
        mock(m,"operational_gate");mock(m,"_work",return_value=self.work);mock(m,"_directory",return_value=self.owned)
        mock(m.operation_lock,"hold_operation_lock",side_effect=self._lock)
        mock(m.operation_lock,"assert_current",side_effect=lambda lease:self.events.append("lock-check"))
        mock(m.os.path,"lexists",return_value=False);mock(Path,"mkdir",side_effect=lambda **_:self.events.append("mkdir"))
        mock(m,"_owner_raw",return_value=b"owner")
        mock(m,"_owned_from_record",return_value=(self.owned,self.owner_record))
        mock(m,"_observe",side_effect=lambda *a:self._observe())
        mock(m,"_dir_fd",side_effect=self._fd)
        mock(m,"_names",side_effect=lambda obj,fd:frozenset(self.work_files if obj==self.work else self.files))
        mock(m,"_write_at",side_effect=self._write);mock(m,"_read_at",side_effect=self._read)
        mock(m,"_read_fd",return_value=m.canonical(f.intent_record))
        mock(m,"_verify_signature",side_effect=lambda *a:self.events.append("verify"))
        mock(m,"_inventory",side_effect=self._inventory)
        mock(m,"_retire_private",side_effect=self._retire_private)
        mock(m,"_retire_directory",side_effect=lambda obj:self.events.append("retire-directory"))
        # Replace cryptography class entirely: no actual key generation or sign.
        mock(m,"Ed25519PrivateKey",new=SimpleNamespace(generate=lambda:self._generate(),from_private_bytes=lambda raw:self._load_key()))
        mock(m.provenance,"observe_stopped_before_scope",side_effect=self._stopped)
    @contextmanager
    def _lock(self,*args):
        self.events.append("lock-acquire")
        try:yield object()
        finally:self.events.append("lock-release")
    @contextmanager
    def _fd(self,obj):yield 7
    def _observe(self):
        self.events.append("observe-current")
        if self.fail_observe:raise ValueError("synthetic expiry")
        return self.before
    def _stopped(self,**_):
        self.events.append("observe-stopped")
        if self.fail_observe:raise ValueError("synthetic expiry")
        f=self.f
        return m.provenance.StoppedScopeObservation(self.before,object(),f.ins_sha,m.digest(f.public),f.scope_raw,f.scope_sha)
    def _generate(self):self.events.append("generate");return self.key
    def _load_key(self):self.events.append("load-private");return self.key
    def _write(self,obj,fd,name,raw):
        self.events.append("write:"+name)
        d=self.work_files if obj==self.work else self.files
        if name in d:raise ValueError("synthetic create collision")
        if self.fail_write==name:raise ValueError("synthetic partial write")
        d[name]=raw
    def _read(self,obj,fd,name,limit):return (self.work_files if obj==self.work else self.files)[name]
    def _retire_private(self,obj):
        self.events.append("retire-private")
        if self.fail_retire:raise ValueError("synthetic private retirement failure")
        self.files.pop(m.PRIVATE,None)
    def _inventory(self,work,owned,before,old):
        names=frozenset(self.files)
        stage="SCOPE_SEALED" if names==m.custody.SCOPE_SEALED else "INSTRUCTION_ISSUED" if names==m.custody.INSTRUCTION_ISSUED else "PREPARED"
        f=self.f;pub,spki=m.require_new_public_disjoint(f.old,f.public);ir=self.files.get("identity-instruction.json");isig=self.files.get("identity-instruction.sig")
        sr=self.files.get("scope.json");ssig=self.files.get("scope.sig")
        h=lambda v:m.digest(v) if v is not None else None
        return m.custody.InventoryMetadata(stage,f.intent.intent_sha,f.intent.recipe_sha,f.scope_commitment,pub,spki,h(ir),h(isig),h(sr),h(ssig))

class Cases(unittest.TestCase):
    def test_public_hard_hold_before_actual_calls(self):
        args=dict(s=None,binding=None,scratch=None,runtime=None,retired=None,native=None,intent_fd=None,intent_pin_fd=None)
        with patch.object(m,"_work",side_effect=AssertionError("actual work")),patch.object(m,"_observe",side_effect=AssertionError("actual provenance")):
            with self.assertRaises(ValueError):m.prepare_and_issue_identity_instruction(**args)
            with self.assertRaises(ValueError):m.issue_stopped_identity_scope(**args,dir=None,state=None)
            with self.assertRaises(ValueError):m.retire_owned_identity_custody(s=None,binding=None,scratch=None,runtime=None)

    def test_mocked_prepare_burn_before_key_and_scope_signature(self):
        with ExitStack() as st:
            h=Harness(st)
            result=m.prepare_and_issue_identity_instruction(**h.kw)
            self.assertFalse(result.execution_authorized)
            e=h.events
            self.assertLess(e.index("write:"+m.provenance.PREPARE_MARKER_NAME),e.index("mkdir"))
            self.assertLess(e.index("mkdir"),e.index("generate"))
            self.assertLess(e.index("write:"+m.OWNER_RECORD),e.index("generate"))
            self.assertLess(e.index("write:instruction-attempt-once"),e.index("sign-instruction"))
            self.assertLess(e.index("sign-instruction"),e.index("write:identity-instruction.sig"))
            self.assertEqual(e.count("observe-current"),2)
            self.assertLess(e.index("lock-acquire"),e.index("observe-current"))
            self.assertEqual(e[-1],"lock-release")
            self.assertIn(m.PRIVATE,h.files);self.assertNotIn("retire-private",e)
        with ExitStack() as st:
            h=Harness(st,stopped=True)
            result=m.issue_stopped_identity_scope(**h.kw,dir=None,state=None)
            self.assertFalse(result.execution_authorized)
            e=h.events
            self.assertLess(e.index("observe-stopped"),e.index("load-private"))
            self.assertLess(e.index("write:scope-attempt-once"),e.index("sign-scope"))
            self.assertLess(e.index("sign-scope"),e.index("retire-private"))
            self.assertLess(e.index("retire-private"),e.index("write:complete.pin"))
            self.assertLess(e.index("lock-acquire"),e.index("observe-stopped"))
            self.assertEqual(e[-1],"lock-release")
            self.assertNotIn(m.PRIVATE,h.files)

    def test_collision_partial_failure_expiry_and_retirement_failure(self):
        with ExitStack() as st:
            h=Harness(st);h.work_files[m.provenance.PREPARE_MARKER_NAME]=b"burned"
            with self.assertRaises(ValueError):m.prepare_and_issue_identity_instruction(**h.kw)
            self.assertNotIn("mkdir",h.events);self.assertNotIn("generate",h.events)
        with ExitStack() as st:
            h=Harness(st);h.fail_write=m.provenance.PREPARE_MARKER_NAME
            with self.assertRaises(ValueError):m.prepare_and_issue_identity_instruction(**h.kw)
            self.assertNotIn("mkdir",h.events);self.assertNotIn("generate",h.events)
        with ExitStack() as st:
            h=Harness(st);h.fail_write="identity-instruction.sig"
            with self.assertRaises(ValueError):m.prepare_and_issue_identity_instruction(**h.kw)
            self.assertLess(h.events.index("write:identity-instruction.sig"),h.events.index("retire-private"))
            self.assertLess(h.events.index("retire-private"),h.events.index("retire-directory"))
            self.assertIn(m.provenance.PREPARE_MARKER_NAME,h.work_files)
        with ExitStack() as st:
            h=Harness(st,stopped=True);h.fail_observe=True
            with self.assertRaises(ValueError):m.issue_stopped_identity_scope(**h.kw,dir=None,state=None)
            self.assertIn("retire-private",h.events);self.assertNotIn("sign-scope",h.events);self.assertNotIn("write:complete.pin",h.events)
            self.assertEqual(h.events[-1],"lock-release")
        with ExitStack() as st:
            h=Harness(st,stopped=True);f=h.f;raw=m.canonical(f.scope|{"expires_at":f.now-1})
            stale=m.provenance.StoppedScopeObservation(h.before,object(),f.ins_sha,m.digest(f.public),raw,m.digest(raw))
            h.mock(m.provenance,"observe_stopped_before_scope",return_value=stale)
            with self.assertRaises(ValueError):m.issue_stopped_identity_scope(**h.kw,dir=None,state=None)
            self.assertIn("retire-private",h.events);self.assertNotIn("sign-scope",h.events);self.assertNotIn("write:complete.pin",h.events)
            self.assertEqual(h.events[-1],"lock-release")
        with ExitStack() as st:
            h=Harness(st,stopped=True);h.fail_retire=True
            with self.assertRaises(ValueError):m.issue_stopped_identity_scope(**h.kw,dir=None,state=None)
            self.assertIn("retire-private",h.events);self.assertNotIn("write:complete.pin",h.events)

    def test_unknown_inventory_and_inode_swap_do_not_delete(self):
        identity=m.DirectoryIdentity(m.custody.CUSTODY,1,2)
        with patch.object(m,"_regular",return_value=(9,8,7,6,5)),patch.object(m.os,"unlink") as unlink:
            with self.assertRaises(ValueError):m._unlink_exact(identity,7,m.PRIVATE,(1,2,3,4,5))
            unlink.assert_not_called()
        @contextmanager
        def fake_fd(expected):yield 7
        with patch.object(m,"_dir_fd",side_effect=fake_fd),patch.object(m,"_names",return_value=frozenset({"unexpected"})),patch.object(m,"_unlink_exact") as unlink,patch.object(Path,"rmdir") as rmdir:
            with self.assertRaises(ValueError):m._retire_directory(identity)
            unlink.assert_not_called();rmdir.assert_not_called()
        with patch.object(m,"_directory",return_value=m.DirectoryIdentity(m.custody.CUSTODY,1,9)),patch.object(m.os,"fstat",side_effect=AssertionError("foreign inode")),patch.object(m.os,"unlink") as unlink:
            with self.assertRaises(ValueError):m._check_dir(identity,7)
            unlink.assert_not_called()


    def test_explicit_retire_private_first_even_if_later_inventory_or_delete_fails(self):
        owned=m.DirectoryIdentity(m.custody.CUSTODY,3,4)
        work=m.DirectoryIdentity(Path("/synthetic-work"),1,2)
        @contextmanager
        def fake_fd(expected):yield 7
        for failure in ("malformed-known","unknown","public-delete"):
            with self.subTest(failure=failure):
                names={m.PRIVATE,"identity-public.key"}
                if failure=="unknown":names.add("unexpected")
                events=[]
                def regular(expected,fd,name):
                    if failure=="malformed-known" and name=="identity-public.key":
                        raise ValueError("synthetic malformed public file")
                    return (1,2,3,4,5)
                def unlink(expected,fd,name,identity):
                    events.append("unlink:"+name)
                    if failure=="public-delete" and name=="identity-public.key":
                        raise ValueError("synthetic public deletion failure")
                    names.remove(name)
                with ExitStack() as st:
                    def mock(target,key,**kw):return st.enter_context(patch.object(target,key,**kw))
                    mock(m,"operational_gate");mock(m,"_work",return_value=work)
                    @contextmanager
                    def fake_lock(*args):yield object()
                    mock(m.operation_lock,"hold_operation_lock",side_effect=fake_lock)
                    mock(m.operation_lock,"assert_current")
                    mock(m,"_owned_from_record",return_value=(owned,{}))
                    mock(m.os.path,"lexists",return_value=True)
                    mock(m,"_dir_fd",side_effect=fake_fd);mock(m,"_names",side_effect=lambda expected,fd:frozenset(names))
                    mock(m,"_regular",side_effect=regular);mock(m,"_unlink_exact",side_effect=unlink)
                    rmdir=mock(Path,"rmdir")
                    with self.assertRaises(ValueError):m.retire_owned_identity_custody(s=None,binding=None,scratch=None,runtime=None)
                    self.assertEqual(events[0],"unlink:"+m.PRIVATE)
                    self.assertNotIn(m.PRIVATE,names);self.assertIn("identity-public.key",names)
                    if failure=="unknown":self.assertIn("unexpected",names)
                    rmdir.assert_not_called()
                    if failure=="public-delete":self.assertEqual(events,["unlink:"+m.PRIVATE,"unlink:identity-public.key"])
                    else:self.assertEqual(events,["unlink:"+m.PRIVATE])
if __name__=="__main__":unittest.main(verbosity=2)
