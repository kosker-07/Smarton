"""Strict40 dormant import, passive wait and exact batched read source tests."""
import inspect,json,unittest
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_observer as m
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as p
from tests.deploy import current115_product_test_phase2_preliminary_child_observers as leaf

class Strict40FollowupTest(unittest.TestCase):
    def test_same_profile_native_entry_imports(self):
        for f,name in ((p.observe_before_instruction,"observe_preliminary_issuer"),(p.observe_stopped_before_scope,"observe_stopped_reviewer"),(m.advance_preliminary_stopped_scope,"observe_stopped_reviewer")):
            source=inspect.getsource(f)
            self.assertIn("current115_product_test_phase2_strict40_native_observation import "+name,source)
        self.assertIn("tests/deploy/current115_product_test_phase2_strict40_native_observation.py",p.RECIPE_SOURCES)
        with self.assertRaises(ValueError):m.gate()

    def _origin(self,stage,wall_limit=500000000,mono_limit=401000000000):
        budget=m.common.ObserverBudget(wall_limit,mono_limit,500000000,"a"*64)
        return m._ChildOrigin(None,(3,4,5,6,7),11,22,m.Path("/mock"),(1,2),((3,4),(5,6)),budget,41,stage)

    def test_passive_wait_never_extends_original(self):
        with patch.object(m.common,"_clock",return_value=(100000000,1000000000)):
            self.assertEqual(m._retired_passive_deadline(self._origin(1)),101)
            self.assertEqual(m._fresh_passive_deadline(self._origin(2)),181)
            self.assertEqual(m._retired_passive_deadline(self._origin(1,120000000,21000000000)),21)
            self.assertEqual(m._fresh_passive_deadline(self._origin(2,120000000,21000000000)),21)
            with self.assertRaises(ValueError):m._retired_passive_deadline(self._origin(2))
            with self.assertRaises(ValueError):m._fresh_passive_deadline(self._origin(2,90000000,1000000000))

    def test_observation_window_starts_only_after_exact_passive_frame(self):
        for prior,stage,helper,passive in ((1,2,"_retired_passive_deadline",101),(2,3,"_fresh_passive_deadline",181)):
            origin=self._origin(prior)
            with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",return_value=origin),patch.object(m,helper,return_value=passive),patch.object(m,"_exchange_frame") as exchange,patch.object(m.common,"_stage_check"),patch.object(m.common,"_stage_deadline",return_value=41):
                self.assertEqual(m._child_when(stage),41)
                exchange.assert_called_once_with(origin.parent,origin.fds[3],m.WHEN[stage],origin.budget,passive,False)
                self.assertEqual((m._CHILD_ORIGIN.stage,m._CHILD_ORIGIN.deadline,m._CHILD_ORIGIN.budget),(stage,41,origin.budget))
            with patch.object(m,"_CHILD_ORIGIN",origin),patch.object(m,"_CHILD_ORIGIN_STATE","BOUND"),patch.object(m,"_reobserve_child_origin",return_value=origin),patch.object(m,helper,return_value=passive),patch.object(m,"_exchange_frame",side_effect=ValueError("mock incorrect frame")),patch.object(m.common,"_stage_deadline") as observe:
                with self.assertRaises(ValueError):m._child_when(stage)
                observe.assert_not_called();self.assertIs(m._CHILD_ORIGIN,origin)

    def _batch_fixture(self):
        token="a"*12;business_token="b"*12;work=leaf.OwnedWork(3,leaf.Path("/tmp/smarton-product-business-"+business_token),(1,2))
        def peer(suffix,digit):return dict(name=work.path.name+suffix,container_id=digit*64,image_id="sha256:"+digit*64)
        customer=peer("-customer","1")
        h=dict(scratch_token=business_token,peers=dict(customer=customer,start=peer("-start-client","2"),a01=peer("-a01-client","3")))
        a=dict(customer_container_id=customer["container_id"],customer_image_id=customer["image_id"],reviewer_container_id="4"*64,reviewer_image_id="sha256:"+"4"*64)
        expected,_=leaf._expected_old_native_resources(work,token,a,h)
        return work,token,a,h,expected

    def test_batch_retains_exact_target_names_and_labels_mock(self):
        work,token,a,h,expected=self._batch_fixture();calls=[]
        def run(argv,**kw):
            calls.append(argv);kind=argv[1];names=sorted(n for k,n in expected if k==kind)
            if argv[2]=="ls":
                field={"container":"Names","image":"Repository","network":"Name","volume":"Name"}[kind]
                rows=[{field:n.rsplit(":",1)[0],"Tag":n.rsplit(":",1)[1]} if kind=="image" else {field:n} for n in names]
                return SimpleNamespace(returncode=0,stderr=b"",stdout=("\n".join(json.dumps(v) for v in rows)+"\n").encode())
            self.assertEqual(argv,["docker",kind,"inspect",*names])
            rows=[]
            for name in names:
                if kind=="image":v={"RepoTags":[name],"Id":"sha256:"+"a"*64,"Config":{"Labels":{leaf.LABEL:token}}}
                elif kind=="container":v={"Name":"/"+name,"Id":"a"*64,"Config":{"Labels":{leaf.LABEL:token}}}
                elif kind=="network":v={"Name":name,"Id":"a"*64,"Labels":{leaf.LABEL:token}}
                else:v={"Name":name,"Labels":{leaf.LABEL:token}}
                rows.append(v)
            return SimpleNamespace(returncode=0,stderr=b"",stdout=json.dumps(rows).encode())
        with patch.object(leaf.subprocess,"run",side_effect=run):
            self.assertEqual(set(leaf._batch_owned_old_native_resources(work,token,a,h)),expected)
        self.assertEqual(len(calls),8)
        with patch.object(leaf.subprocess,"run",return_value=SimpleNamespace(returncode=0,stderr=b"",stdout=b'{"Names":"wrong"}\n')) as call:
            with self.assertRaises(ValueError):leaf._batch_owned_old_native_resources(work,token,a,h)
            call.assert_called_once()

if __name__=="__main__":unittest.main()
