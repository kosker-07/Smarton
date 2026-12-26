"""Corrected-115 exact source-FD output review profile: pre-connection tests only."""
import os,unittest
from unittest.mock import patch,Mock
from internal.runtime.specialist_output_promotion import _PrivateConnection,_REVIEW,_REVIEW_ROLE,_PROMOTE,_PROMOTE_ROLE
class ProfileScope(unittest.TestCase):
    def attempt(self,profile,db,env,allowed,*,role=_REVIEW_ROLE,sig=_REVIEW,enabled=True):
        class Reached(Exception):pass
        cn=Mock(side_effect=Reached)
        adapter=_PrivateConnection(cn,expected_database=db,body_sha256="a"*64,role=role,signature=sig,enabled=enabled,source_fd_profile=profile)
        with patch.dict(os.environ,env,clear=True):
            with self.assertRaises(Reached if allowed else ValueError):
                with adapter.transaction():pass
        self.assertEqual(cn.call_count,int(allowed))
    def test_fresh_exact_pair_and_fixture_guards(self):
        e=dict(GITHUB_ACTIONS="true",SMARTON_SPECIALIST_115_ACTUAL_DISPOSABLE_ONLY="yes",SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY="yes")
        self.attempt("corrected-115-review","smarton",e,True)
        for key in e:
            self.attempt("corrected-115-review","smarton",{k:v for k,v in e.items() if k!=key},False)
        for db in ("smarton_w07_service","smarton_strategy_fixture","postgres"):
            self.attempt("corrected-115-review",db,e,False)
        self.attempt("corrected-115-review","smarton",e,False,role=_PROMOTE_ROLE,sig=_PROMOTE)
        self.attempt("corrected-115-review","smarton",e,False,enabled=False)
    def test_old_mixed_exact_pair_unchanged(self):
        e=dict(GITHUB_ACTIONS="true",SMARTON_GM_ACTUAL_SETUP_ONLY="yes",SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY="yes")
        self.attempt("guarded-mixed-review","smarton_w07_service",e,True)
        self.attempt("guarded-mixed-review","smarton",e,False)
        self.attempt("corrected-115-review","smarton",e,False)
        self.attempt("other","smarton",e,False)
    def test_default_one_rpc_unchanged(self):
        self.attempt(None,"smarton",{},True)
        self.attempt(None,"smarton",{},False,enabled=False)
    def test_handoff_no_ambient_activation(self):
        from tests.deploy.specialist_115_full_round_handoff import plan_media_from_actual_copy,observe_completed,response_reviewer
        cn=Mock(side_effect=AssertionError("disabled"))
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(RuntimeError):response_reviewer(cn,body_sha256="a"*64,reviewer_actor="fixture")
            with self.assertRaises(RuntimeError):plan_media_from_actual_copy(admin=cn,connect=cn,tenant="fixture",subject="subject",request="a"*48,until=None)
            with self.assertRaises(RuntimeError):observe_completed(admin=cn,connect=cn,tenant="fixture",subject="subject",request="a"*48,body_sha256="a"*64)
        cn.assert_not_called()
if __name__=="__main__":unittest.main()
