"""Mock exact old native inventory transport; no Docker or authority."""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.deploy import current115_product_test_phase2_child_runtime_locator as locator

class Cases(unittest.TestCase):
    def _fixture(self):
        self.token="a"*12;business="b"*12
        self.work=locator.OwnedWork(3,Path("/tmp")/("smarton-product-business-"+business),(1,2))
        def cid(i):return format(i,"064x")
        def image(i):return "sha256:"+cid(i)
        self.h={"scratch_token":business,"peers":{}}
        for i,(role,suffix) in enumerate((("customer","-customer"),("start","-start-client"),("a01","-a01-client")),1):
            self.h["peers"][role]={"name":self.work.path.name+suffix,"container_id":cid(i),"image_id":image(i)}
        self.a={"customer_container_id":cid(1),"customer_image_id":image(1),"reviewer_container_id":cid(4),"reviewer_image_id":image(4)}
        expected,_=locator._expected_old_native_resources(self.work,self.token,self.a,self.h)
        self.expected=expected;self.names={k:sorted(n for ty,n in expected if ty==k) for k in ("container","image","network","volume")}
        self.calls=[]
    def _mock(self,bad=None):
        def call(args,**kw):
            self.calls.append(args);self.assertEqual(args[0],"docker");self.assertEqual(kw,{"capture_output":True,"timeout":10})
            kind,verb=args[1:3];names=self.names[kind]
            stderr=b"";rc=0
            if verb=="ls":
                self.assertEqual(args,["docker",kind,"ls"]+(["--all"] if kind in ("container","image") else [])+["--format","{{json .}}"])
                field={"container":"Names","image":"Repository","network":"Name","volume":"Name"}[kind]
                rows=[]
                for n in names:
                    if kind=="image":
                        repo,tag=n.rsplit(":",1);rows.append({field:repo,"Tag":tag})
                    else:rows.append({field:n})
                if bad=="duplicate" and kind=="container":rows.append(rows[0])
                if bad=="missing" and kind=="container":rows.pop()
                raw=b"".join(json.dumps(row).encode()+b"\n" for row in rows)
            else:
                self.assertEqual(verb,"inspect");self.assertEqual(args,["docker",kind,"inspect",*names])
                rows=[]
                for i,n in enumerate(names):
                    labels={locator.LABEL:self.token}
                    if kind=="image":item={"RepoTags":[n],"Id":"sha256:"+format(i+1,"064x"),"Config":{"Labels":labels}}
                    elif kind=="container":item={"Name":"/"+n,"Id":format(i+1,"064x"),"Config":{"Labels":labels}}
                    elif kind=="network":item={"Name":n,"Id":format(i+1,"064x"),"Labels":labels}
                    else:item={"Name":n,"Labels":labels}
                    rows.append(item)
                if bad=="wrong_label" and kind=="container":rows[0]["Config"]["Labels"][locator.LABEL]="c"*12
                if bad=="wrong_name" and kind=="container":rows[0]["Name"]="/unrelated"
                if bad=="wrong_tag" and kind=="image":rows[0]["RepoTags"]=["unrelated:review"]
                if bad=="extra" and kind=="container":rows.append(rows[0])
                if bad=="reorder" and kind=="container":rows.reverse()
                if bad=="stderr" and kind=="container":stderr=b"synthetic diagnostic"
                if bad=="nonzero" and kind=="container":rc=1
                raw=json.dumps(rows).encode()
            return SimpleNamespace(returncode=rc,stdout=raw,stderr=stderr)
        return call
    def test_exact_four_list_and_four_inspect(self):
        self._fixture()
        with patch.object(locator.subprocess,"run",side_effect=self._mock()):
            items=locator._batch_owned_old_native_resources(self.work,self.token,self.a,self.h)
        self.assertEqual(set(items),self.expected);self.assertEqual(len(items),15)
        self.assertEqual(len(self.calls),8)
        self.assertEqual([c[1:3] for c in self.calls],[[ty,op] for ty in ("container","image","network","volume") for op in ("ls","inspect")])
    def test_fail_closed_each_mismatch(self):
        for bad in ("duplicate","missing","wrong_label","wrong_name","wrong_tag","extra","reorder","stderr","nonzero"):
            with self.subTest(bad=bad):
                self._fixture()
                with patch.object(locator.subprocess,"run",side_effect=self._mock(bad)),self.assertRaises(ValueError):
                    locator._batch_owned_old_native_resources(self.work,self.token,self.a,self.h)
