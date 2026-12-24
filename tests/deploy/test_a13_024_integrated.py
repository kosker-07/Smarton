"""Combined deployment gate: old valid 023 is not enough for provider/collector."""
import pathlib,sys,unittest,re
from hashlib import sha256
from unittest.mock import patch,Mock
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/smarton'))
from preflight import validate_a13_inputs,validate_a13_collection_modes
from internal.runtime.worker_launch import create_worker,WorkerUnavailable
from internal.runtime.a13_collect_launch import main
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector,ProjectionDenied

class IntegratedTests(unittest.TestCase):
    def setUp(self):
        self.root=pathlib.Path('/fixture')
        self.scope={'SMARTON_A13_CUSTOMER_ENABLE':'1','SMARTON_A13_CUSTOMER_READ_AUTHORIZED':'1'}
    def test_worker_preflight_requires_024_before_secret_read(self):
        env={**self.scope,'SMARTON_WORKER_ENABLE':'authorized','SMARTON_A13_PROJECTION_COLLECT_ENABLE':'authorized'}
        for extra in ({},{'SMARTON_A13_SOURCE_ENABLE':'0'}):
            with patch('preflight.exact_protected_folder') as read:
                with self.assertRaisesRegex(ValueError,'A13 schema not approved'):validate_a13_collection_modes(self.root,{**env,**extra},'customer_api_key','1')
                read.assert_not_called()
    def test_recollect_preflight_requires_024_and_no_worker(self):
        env={**self.scope,'SMARTON_A13_RECOLLECT_ENABLE':'authorized'}
        for extra in ({},{'SMARTON_A13_SOURCE_ENABLE':'1','SMARTON_WORKER_ENABLE':'authorized'}):
            with patch('preflight.exact_protected_folder') as read:
                with self.assertRaisesRegex(ValueError,'isolated accepted schema'):validate_a13_collection_modes(self.root,{**env,**extra},'local_chatgpt','0')
                read.assert_not_called()
    def test_worker_and_recollect_launcher_fail_before_io_without_024(self):
        with patch.dict('os.environ',{'SMARTON_WORKER_ENABLE':'authorized','SMARTON_A13_PROJECTION_COLLECT_ENABLE':'authorized'},clear=True),patch('pathlib.Path.is_file',side_effect=AssertionError('secret IO')):
            with self.assertRaises(WorkerUnavailable):create_worker()
        with patch.dict('os.environ',{'SMARTON_A13_RECOLLECT_ENABLE':'authorized'},clear=True),patch('pathlib.Path.iterdir',side_effect=AssertionError('secret IO')):
            self.assertEqual(main(),78)
    def test_strict_collector_checks_all_three_024_markers(self):
        db=Mock();c=PrivateA13ProjectionCollector(lambda:None,expected_database='fixture',private_directory='/fixture',require_source_lineage=True)
        for value in (None,(True,False),(False,True),(False,False)):
            db.execute.return_value.fetchone.return_value=value
            with self.assertRaises(ProjectionDenied):c._source_guard(db)
        db.execute.return_value.fetchone.return_value=(True,True)
        c._source_guard(db)
        q=db.execute.call_args.args[0]
        self.assertIn('a13_ga4_lineage',q);self.assertIn('relforcerowsecurity',q);self.assertIn('p.prosrc',q)
        signatures,hashes,entrypoints=db.execute.call_args.args[1]
        self.assertEqual(entrypoints,[True,False,True,False])
        sources={'a13_projection_binding':'021_a13_draft_projection.proposal.sql',
                 'a13_projection_lineage':'024_a13_ga4_source_lineage.proposal.sql',
                 'publish_a13_projection':'024_a13_ga4_source_lineage.proposal.sql',
                 'a13_source_lineage_current':'024_a13_ga4_source_lineage.proposal.sql'}
        for sig,digest in zip(signatures,hashes):
            name=sig.split('.')[1].split('(')[0]
            text=(ROOT/'internal/db'/sources[name]).read_text()
            body=re.search(r'CREATE(?: OR REPLACE)? FUNCTION snapshot_v1\.'+name+r'\(.*?AS \$fn\$(.*?)\$fn\$;',text,re.S).group(1)
            self.assertEqual(sha256(body.encode()).hexdigest(),digest)
        # 021 binding is an unchanged wrapper; the 024 intermediate is the
        # direct source fence. Source asserts the actual call chain.
        binding=(ROOT/'internal/db'/sources['a13_projection_binding']).read_text()
        self.assertIn('FROM snapshot_v1.a13_projection_lineage(t,s,j,w,g)',binding)
    def test_compose_024_dependency_and_isolation(self):
        for name in ('compose.delivery-worker.yaml','compose.a13-recollect.yaml'):
            s=(ROOT/'deploy/smarton'/name).read_text()
            self.assertIn('SMARTON_A13_SOURCE_ENABLE',s);self.assertIn('condition: service_completed_successfully',s)
        customer=(ROOT/'deploy/smarton/compose.a13-customer.yaml').read_text()
        self.assertNotIn('projection-writer',customer)
        op=(ROOT/'deploy/smarton/compose.a13-source-operator.yaml').read_text()
        self.assertIn('secrets: [smarton-db-ca.pem, db-admin-password]',op)
        self.assertNotIn('private-drafts',op)

if __name__=='__main__':unittest.main()
