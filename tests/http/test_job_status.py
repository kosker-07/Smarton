import unittest
from internal.contracts.service import Context,Response,Service,Submission,JOB_STATES,MAX_SAFE_COUNT

class JobStatusContract(unittest.TestCase):
    def setUp(self):
        self.ctx=Context("tenant","subject",True,True)
        self.counts={key:0 for key in JOB_STATES}
        self.result=Response(200,{"counts":self.counts})
        self.calls=[]
        def adapter(ctx):
            self.calls.append(ctx)
            return self.result
        self.service=Service(lambda *_:Response(404),lambda *_:Submission.DENIED,
                             lambda:True,lambda:True,adapter)
    def call(self,ctx=None,method="GET",body=None):
        return self.service.handle(self.ctx if ctx is None else ctx,method,"/v1/jobs/status",body=body)
    def test_exact_zero_and_safe_count(self):
        self.assertEqual(self.call().body,{"counts":self.counts})
        self.counts["running"]=MAX_SAFE_COUNT
        self.assertEqual(self.call().body["counts"]["running"],MAX_SAFE_COUNT)
    def test_no_permissions_no_adapter(self):
        for ctx in (Context("t","s",False,True),Context("t","s",True,False)):
            self.assertEqual(self.call(ctx).status,403)
        self.assertEqual(self.call(method="POST").status,405)
        self.assertEqual(self.call(body={}).status,400)
        self.assertEqual(self.calls,[])
    def test_adapter_denial_and_failure_scrub(self):
        for status,expected in ((403,403),(404,503),(503,503)):
            self.result=Response(status,{"private":"data"})
            self.assertEqual(self.call(),Response(expected))
    def test_bad_counts_fail_closed(self):
        for bad in (True,-1,MAX_SAFE_COUNT+1,1.2,"3",None):
            self.result=Response(200,{"counts":{**self.counts,"running":bad}})
            self.assertEqual(self.call(),Response(503))
        for counts in ({**self.counts,"tenant":"leak"},{"planned":0}):
            self.result=Response(200,{"counts":counts})
            self.assertEqual(self.call(),Response(503))
        self.result=Response(200,{"counts":self.counts,"tenant":"leak"})
        self.assertEqual(self.call(),Response(503))
