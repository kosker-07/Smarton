import json,unittest
from unittest.mock import patch
from internal.runtime.a13_collect_launch import parse_plan,dsn_config,main
from internal.runtime.worker import QueueWorker,WorkerScope,Tick
from threading import Event
from internal.queue.postgres import PostgresQueue

class CollectorLaunch(unittest.TestCase):
    def setUp(self):
        self.value={'database':'smarton','tenant':'Lale','subject':'Okur','job':'fixture','worker':'fixture-a13','generation':1,'expiresAt':1000}
        self.dsn=dict(host='smarton-db',dbname='smarton',user='a13_projection_writer',password='fixture',sslmode='verify-full',sslrootcert='/run/secrets/smarton-db-ca.pem')
    def parse(self,value):return parse_plan(json.dumps(value).encode(),500)
    def test_exact_identity_and_no_digest_selector(self):
        db,key,expires=self.parse(self.value)
        self.assertEqual((db,key.tenant,key.job_id,key.lease_generation,expires),('smarton','Lale','fixture',1,1000))
        for changes in ({'output_sha256':'a'*64},{'generation':True},{'generation':3},{'expiresAt':500},{'expiresAt':5000},{'worker':'bad space'},{'database':'../wrong'},{'job':'../wrong'}):
            with self.assertRaises(ValueError):self.parse({**self.value,**changes})
        with self.assertRaises(ValueError):parse_plan(b'{"database":"first","database":"second"}',500)
    def test_recollection_only_writer_tls_dsn(self):
        self.assertEqual(dsn_config(self.dsn,'smarton')['user'],'a13_projection_writer')
        for changes in ({'user':'a13_customer_reader'},{'dbname':'other'},{'sslmode':'require'},{'sslrootcert':'/tmp/ca.pem'},{'options':'-c role=other'},{'host':'/socket'},{'port':'0'}):
            with self.assertRaises(ValueError):dsn_config({**self.dsn,**changes},'smarton')
    def test_disabled_or_provider_config_hold_pre_io(self):
        for env in ({},{'SMARTON_A13_RECOLLECT_ENABLE':'authorized','OPENAI_API_KEY':'fixture'},{'SMARTON_A13_RECOLLECT_ENABLE':'authorized','SMARTON_WORKER_ENABLE':'authorized'}):
            with patch.dict('os.environ',env,clear=True),patch('pathlib.Path.iterdir',side_effect=AssertionError('no secret read')):
                self.assertEqual(main(),78)
    def test_worker_projection_only_atomic_preapproved(self):
        q=PostgresQueue(lambda:None,lambda:None);scope=WorkerScope('Lale','Okur','fixture')
        args=dict(ready=lambda:True,coordinator_for=lambda _:None,job_key='fixture',projection_collect=lambda _:True)
        with self.assertRaises(ValueError):QueueWorker(q,scope,**args,receipt_confirmed=lambda *_:True)
        with self.assertRaises(ValueError):QueueWorker(q,scope,**args,atomic_promote=lambda *_:True)
        worker=QueueWorker(q,scope,**args,atomic_promote=lambda *_:True,authorized_claim=lambda:None)
        with patch.object(worker,'tick',return_value=Tick.REVIEW_PENDING) as tick:
            self.assertEqual(worker.run(Event()),Tick.REVIEW_PENDING);tick.assert_called_once()
        with patch.object(worker,'tick',return_value=Tick.HOLD) as tick:
            self.assertEqual(worker.run(Event()),Tick.HOLD);tick.assert_called_once()
if __name__=='__main__':unittest.main()
