"""Disposable filesystem and synthetic independent custody authorization tests."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import gm_commitment_broker_contract_test as fixture
from internal.runtime.gm_private_store_custody_proposal import (
    CustodyEnrollment, CustodyAttestation, CustodyAuthorityGateway,
    LockedCustodyAuthority, OwnerLocalPrivateStoreCustody,
)
from internal.runtime.gm_commitment_broker_proposal import SourceIdentity
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey


class Witness(LockedCustodyAuthority):
    def __init__(self, authority, source, projection):
        self.authority=authority
        self.source=source
        self.projection=projection
        self.calls=0
    def current(self):
        a=self.authority
        self.calls+=1
        if (a.revoked or not self.projection.active or
            (a.deny_second and self.calls>=2)):return None
        token=object() if a.swap_second and self.calls>=2 else a.token
        return CustodyAttestation(a.record,a.peer,a.custodian,self.projection,
                                  token,self.source,self.projection.proof())


class SyntheticAuthority(CustodyAuthorityGateway):
    """Fictional only: independent stored record+peer and active DB-view identity.
    The real authenticated transaction/identity provider is intentionally absent.
    """
    def __init__(self, record, projection):
        self.record=record
        self.projection=projection
        self.peer=record.broker.planner_principal
        self.custodian=record.custodian_principal
        self.token=object()
        self.revoked=False
        self.deny_second=False
        self.swap_second=False
        self.fail_exit=False
        self.mutex=threading.Lock()
        self.entries=0
    @contextmanager
    def open_locked(self, enrollment, source, projection):
        with self.mutex:
            self.entries+=1
            if (self.revoked or enrollment!=self.record or
                projection is not self.projection or not projection.active):
                raise PermissionError()
            try:yield Witness(self,source,projection)
            finally:
                if self.fail_exit:raise PermissionError()
    def revoke(self):
        with self.mutex:self.revoked=True


@unittest.skipIf(os.geteuid()==0,"owner-local custody is deliberately nonroot")
class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.fixed=fixture.BrokerContract()
        self.fixed.setUp()
        self.e=self.fixed.enrollment
        self.source=next(s for s in self.e.source_identities if s.source_job is not None)
        self.key=ExecutionKey(self.e.key.tenant,self.e.key.subject,self.source.source_job,
                              self.source.producer,self.source.source_generation)
        self.raw=self.fixed.data[self.source.digest]
        self.temp=tempfile.TemporaryDirectory(prefix="fictional-gm-custody-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.store=PrivateDraftStore(self.root)
        self.addCleanup(self.store.close)
        for source in self.e.source_identities:
            if source.source_job is None:continue
            key=ExecutionKey(self.e.key.tenant,self.e.key.subject,source.source_job,
                             source.producer,source.source_generation)
            self.assertTrue(self.store.put(key,source.digest,self.fixed.data[source.digest]))
        info=os.fstat(self.store._dir)
        self.record=CustodyEnrollment(self.e,"storage-officer","source-officer",
             "owner-officer","storage-process",info.st_dev,info.st_ino,info.st_uid,950)
        self.auth=SyntheticAuthority(self.record,self.fixed.view)
        self.adapter=self.make()
        self.fixed.view.active=True
        self.path=self.root/self.store._name(self.key,self.source.digest)
    def make(self,**override):
        args=dict(enrollment=self.record,store=self.store,authority=self.auth,
                  clock=self.fixed.clock,enabled=True)
        adapter=OwnerLocalPrivateStoreCustody(**(args|override))
        self.addCleanup(adapter.close)
        return adapter
    def read(self,adapter=None,source=None,enrollment=None,projection=None):
        return (adapter or self.adapter).read_exact(enrollment or self.e,source or self.source,
                                                      projection or self.fixed.view)
    def test_actual_four_files_broker_commitment(self):
        expected=self.fixed.broker().commitment()
        got=self.fixed.broker(storage_gateway=self.adapter).commitment()
        self.assertEqual(got,expected)
        self.assertIsNotNone(got)
        self.assertFalse(got.execution_authorized)
        self.assertEqual(self.auth.entries,4)
    def test_real_owner_file_and_fd(self):
        self.assertEqual(self.read(),self.raw)
        self.assertEqual(self.path.stat().st_uid,os.geteuid())
        self.assertEqual(self.path.stat().st_nlink,1)
    def test_off_missing_authority_closed(self):
        self.assertIsNone(self.read(self.make(enabled=False)))
        self.assertIsNone(self.read(self.make(authority=None)))
        self.adapter.close()
        self.assertIsNone(self.read())
        self.assertEqual(self.auth.entries,0)
    def test_other_directory_inode_and_owner_denied(self):
        self.assertIsNone(self.read(self.make(enrollment=replace(self.record,store_inode=self.record.store_inode+1))))
        self.assertIsNone(self.read(self.make(enrollment=replace(self.record,store_uid=self.record.store_uid+1))))
        with tempfile.TemporaryDirectory() as other:
            store=PrivateDraftStore(other)
            try:self.assertIsNone(self.read(self.make(store=store)))
            finally:store.close()
    def test_owner_approval_independent(self):
        self.assertIsNone(self.read(self.make(enrollment=replace(self.record,storage_approver=self.record.source_approver))))
        self.assertIsNone(self.read(self.make(enrollment=replace(self.record,storage_approver=self.e.planner_principal))))
        self.assertIsNone(self.read(self.make(enrollment=replace(self.record,expires_at=899))))
    def test_forged_approval_ids_or_cross_tenant_or_subject_denied(self):
        for e in (replace(self.e,storage_approval_id="other-approval"),
                  replace(self.e,key=replace(self.e.key,tenant="other-tenant")),
                  replace(self.e,key=replace(self.e.key,subject="other-viewer")),
                  replace(self.e,key=replace(self.e.key,job_id="other-gm")),
                  replace(self.e,key=replace(self.e.key,worker_actor="other-gm-worker")),
                  replace(self.e,key=replace(self.e.key,lease_generation=2))):
            self.assertIsNone(self.read(enrollment=e))
        self.assertEqual(self.auth.entries,0)
    def test_forged_source_actor_job_generation_digest_path(self):
        for source in (replace(self.source,producer="other-actor"),
                       replace(self.source,source_job="other-job"),
                       replace(self.source,source_generation=2),
                       replace(self.source,digest="2"*64),
                       replace(self.source,receipt="../secret"),
                       replace(self.source,source_job="../secret"),
                       replace(self.source,digest="/etc/passwd")):
            self.assertIsNone(self.read(source=source))
        self.assertEqual(self.auth.entries,0)
    def test_profile_receipt_not_private(self):
        source=next(s for s in self.e.source_identities if s.source_job is None)
        self.assertIsNone(self.read(source=source))
        self.assertEqual(self.auth.entries,0)
    def test_authenticated_peer_and_custodian_mismatch(self):
        self.auth.peer="wrong-planner"
        self.assertIsNone(self.read())
        self.auth.peer=self.e.planner_principal
        self.auth.custodian="wrong-owner-process"
        self.assertIsNone(self.read())
    def test_untrusted_identical_projection_and_closed_transaction(self):
        view=fixture.View(self.fixed.proof,self.fixed.rows)
        view.active=True
        self.assertIsNone(self.read(projection=view))
        self.fixed.view.active=False
        self.assertIsNone(self.read())
    def test_projection_substitution_denies(self):
        rows=self.fixed.view.rows
        for row in (replace(rows[0],tenant="foreign"),
                    replace(rows[0],verified=False),
                    replace(rows[0],expires_at=101),
                    replace(rows[0],id="other-receipt")):
            self.fixed.view.rows=(row,)+rows[1:]
            self.assertIsNone(self.read())
    def test_changed_proof_and_expiry(self):
        self.fixed.view.current=replace(self.fixed.proof,seal_sha256="3"*64)
        self.assertIsNone(self.read())
        self.fixed.view.current=self.fixed.proof
        self.fixed.clock=lambda:1000
        self.assertIsNone(self.read(self.make(clock=self.fixed.clock)))
    def test_revoked_before_read(self):
        self.auth.revoke()
        self.assertIsNone(self.read())
    def test_current_attestation_denied_or_token_changed_after_read(self):
        self.auth.deny_second=True
        self.assertIsNone(self.read())
        self.auth.deny_second=False
        self.auth.swap_second=True
        self.assertIsNone(self.read())
    def test_failed_authority_context_exit(self):
        self.auth.fail_exit=True
        self.assertIsNone(self.read())
    def test_symlink_denied(self):
        data=self.root/"foreign.json"
        data.write_bytes(self.raw)
        data.chmod(0o600)
        self.path.unlink()
        self.path.symlink_to(data)
        self.assertIsNone(self.read())
    def test_hardlink_denied(self):
        alias=self.root/"alias.json"
        os.link(self.path,alias)
        self.assertEqual(self.path.stat().st_nlink,2)
        self.assertIsNone(self.read())
    def test_fifo_and_directory_denied(self):
        self.path.unlink()
        os.mkfifo(self.path,0o600)
        self.assertIsNone(self.read())
        self.path.unlink()
        self.path.mkdir(mode=0o700)
        self.assertIsNone(self.read())
    def test_permissions_file_and_directory_denied(self):
        self.path.chmod(0o644)
        self.assertIsNone(self.read())
        self.path.chmod(0o600)
        self.root.chmod(0o755)
        self.assertIsNone(self.read())
        self.root.chmod(0o700)
    def test_actual_foreign_owned_file_denied(self):
        if os.getenv("GITHUB_ACTIONS")!="true":
            self.skipTest("actual foreign UID exercised in disposable CI only")
        subprocess.run(["sudo","-n","chown","0",str(self.path)],check=True)
        self.assertEqual(self.path.stat().st_uid,0)
        self.assertIsNone(self.read())
    def test_wrong_size_or_tampered_digest(self):
        self.path.write_bytes(b"")
        self.assertIsNone(self.read())
        self.path.write_bytes(b"x"*16385)
        self.assertIsNone(self.read())
        self.path.write_bytes(b"x"*len(self.raw))
        self.assertIsNone(self.read())
    def test_same_fd_named_inode_substitution_denied(self):
        old_read=os.read
        replaced=False
        def read(fd,n):
            nonlocal replaced
            value=old_read(fd,n)
            if not replaced:
                replaced=True
                self.path.rename(self.root/"previous.json")
                self.path.write_bytes(self.raw)
                self.path.chmod(0o600)
            return value
        with patch("internal.runtime.gm_private_store_custody_proposal.os.read",read):
            self.assertIsNone(self.read())
        self.assertTrue(replaced)
    def test_independent_storage_revocation_lock_serializes(self):
        start=threading.Event()
        finished=threading.Event()
        original=self.adapter._read_owned
        def revoke():
            start.set()
            self.auth.revoke()
            finished.set()
        def read(*args):
            worker=threading.Thread(target=revoke)
            worker.start()
            self.worker=worker
            self.assertTrue(start.wait(2))
            self.assertFalse(finished.is_set())
            return original(*args)
        with patch.object(self.adapter,"_read_owned",read):
            self.assertEqual(self.read(),self.raw)
        self.worker.join(2)
        self.assertTrue(finished.is_set())
        self.assertIsNone(self.read())


if __name__=="__main__":unittest.main(verbosity=2)
