from dataclasses import replace
import unittest
from unittest.mock import Mock
from hashlib import sha256
from test_role_execution import Spy
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
from internal.skills.role_execution import AttemptBinding,AttemptClaim,Completion,State,Usage

class AttemptBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.a=Spy().auth
        self.req="a"*64
        self.binding=AttemptBinding(self.a,self.req)
        self.claim=AttemptClaim(self.a.key,self.req,self.a.reservation_id,"b"*32)
        self.conn=Mock(side_effect=RuntimeError("private database detail"))
        self.loader=Mock(return_value=self.a.role_job)
    def repo(self,enabled=False):
        return RoleAttemptRepository(self.conn,self.a.key,self.loader,expected_database="disposable",fixture_mode=enabled)
    def test_disabled_never_touches_database_or_loader(self):
        repo=self.repo()
        self.assertIsNone(repo.current(self.a.key))
        self.assertIsNone(repo.claim(self.binding))
        self.assertFalse(repo.audit(None))
        self.assertIsNone(repo.finish(self.claim,self.binding,Completion(State.UNKNOWN_EXTERNAL,self.req,None,None,None,None)))
        self.conn.assert_not_called()
        self.loader.assert_not_called()
    def test_wrong_scope_never_reads_trusted_job(self):
        repo=self.repo(True)
        self.assertIsNone(repo.current(replace(self.a.key,worker_actor="different")))
        self.conn.assert_not_called();self.loader.assert_not_called()
    def test_rejects_unverified_output_and_usage_before_db(self):
        repo=self.repo(True)
        for c in (Completion(State.REVIEW_PENDING,self.req,"c"*64,b"bad",None,Usage(1,1,1)),
                  Completion(State.UNKNOWN_EXTERNAL,self.req,None,None,None,object()),
                  Completion(State.REVIEW_PENDING,self.req,None,None,None,None)):
            self.assertIsNone(repo.finish(self.claim,self.binding,c))
        self.conn.assert_not_called()
    def test_unconfirmed_finish_sanitizes_exception(self):
        with self.assertRaisesRegex(AttemptUnavailable,"attempt transaction unconfirmed"):
            self.repo(True).finish(self.claim,self.binding,Completion(State.UNKNOWN_EXTERNAL,self.req,None,None,None,None))
        self.conn.assert_called_once()
    def test_no_raw_bytes_to_database(self):
        repo=self.repo(True)
        repo._run=Mock(return_value=[("REVIEW_PENDING",)])
        raw=b"fixture"
        c=Completion(State.REVIEW_PENDING,self.req,sha256(raw).hexdigest(),raw,"c"*64,Usage(1,1,1))
        self.assertEqual(repo.finish(self.claim,self.binding,c),State.REVIEW_PENDING)
        args=repo._run.call_args.args[1]
        self.assertNotIn(raw,args)
        self.assertIn(c.output_sha256,args)
