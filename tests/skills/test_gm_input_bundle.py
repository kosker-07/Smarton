import unittest
from dataclasses import replace
from hashlib import sha256
from internal.skills.role_execution import ExecutionKey
from internal.runtime.gm_input_bundle import GMInputSource,bind_gm_sources,_KINDS
def h(x):return sha256(x).hexdigest()
class Test(unittest.TestCase):
    def setUp(self):
        self.key=ExecutionKey("tenant","subject","gm-job","gm-worker",1)
        self.raw={};rows=[]
        for i,(kind,(_,role)) in enumerate(_KINDS.items()):
            value=kind.encode("utf-8");digest=h(value);source_job="source-"+str(i) if role else None;producer="actor-"+str(i) if role else None
            row=GMInputSource("tenant","subject","gm-job","gm-worker","scope",kind,"id-"+str(i),digest,source_job,1 if role else None,producer,None if role else value,200,True)
            rows.append(row)
            if role:self.raw[(ExecutionKey("tenant","subject",source_job,producer,1),digest)]=value
        self.rows=tuple(rows)
    def runit(self,rows=None,resolve=None,clock=lambda:100):
        return bind_gm_sources(self.key,"scope",lambda *_:self.rows if rows is None else rows,resolve or (lambda key,digest:self.raw.get((key,digest))),clock=clock)
    def test_all_six_exact_sources(self):
        b=self.runit();self.assertIsNotNone(b);self.assertEqual(len(b.role_job.inputs),6);self.assertEqual(len(b.evidence),6)
        self.assertEqual({x.kind for x in b.role_job.inputs},set(_KINDS));self.assertTrue(all(x.model_input_authorized is True for x in b.evidence))
    def test_partial_revoked_foreign_altered_never_a_binding(self):
        self.assertIsNone(self.runit(self.rows[:-1]))
        for change in ({"verified":False},{"expires_at":100},{"tenant":"other"},{"digest":"a"*64},{"scope_grant_id":"other"},{"subject":"other"},{"worker":"other"},{"job_id":"other"}):
            self.assertIsNone(self.runit((replace(self.rows[0],**change),*self.rows[1:])))
        self.assertIsNone(self.runit(resolve=lambda *_:b"changed"))
        self.assertIsNone(self.runit((*self.rows[:3],replace(self.rows[3],source_job=self.rows[2].source_job),*self.rows[4:])))
    def test_input_resolver_not_called_for_incomplete(self):
        calls=[];self.assertIsNone(self.runit(self.rows[:3],lambda *x:calls.append(x)));self.assertEqual(calls,[])
    def test_clock_finite_every_read(self):
        for val in (float('nan'),float('inf'),float('-inf'),False):
            self.assertIsNone(self.runit(clock=lambda:val))
        times=iter([100,float('nan')])
        self.assertIsNone(self.runit(clock=lambda:next(times)))
    def test_aggregate_limit(self):
        rows=[];values={}
        for i,row in enumerate(self.rows):
            raw=bytes([65+i])*12000
            digest=h(raw)
            rows.append(replace(row,digest=digest,content=None if row.producer else raw))
            values[digest]=raw
        self.assertIsNone(self.runit(tuple(rows),lambda _,digest:values[digest]))
        rows=[];values={}
        for i,row in enumerate(self.rows):
            raw=bytes([65+i])*10000
            digest=h(raw)
            rows.append(replace(row,digest=digest,content=None if row.producer else raw))
            values[digest]=raw
        self.assertIsNotNone(self.runit(tuple(rows),lambda _,digest:values[digest]))
if __name__=="__main__":unittest.main()
