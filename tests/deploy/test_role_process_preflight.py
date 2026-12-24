import json, unittest
from internal.runtime.role_process_preflight import *
def valid(process='A01_WORKER'):
    return {'process':process,'tenant':'Lale','subject':'subject-one','actor':'worker-one','database':'smarton_fixture','job':'request-one','generation':1,'scopeGrant':'scope-one','scopeGeneration':1,'roleJobSHA256':'1'*64,'sourceManifestSHA256':REVIEW_MANIFEST_SHA}
class TestStartup(unittest.TestCase):
    def test_role_inventories(self):
        self.assertEqual(len(PROCESS_ROLES),13)
        for process,roles in PROCESS_ROLES.items():
            self.assertEqual(len(roles),len(set(roles)))
            self.assertEqual(len(inventory(process)),len(roles)+2)
            self.assertFalse(any('approver' in r or 'importer' in r for r in roles))
            if process.endswith('_WORKER'):
                self.assertFalse(any('hold_writer' in r or 'artifact_reviewer' in r or 'evidence_writer' in r for r in roles))
            else:
                self.assertFalse(set(roles)&set(COMMON_WORKER))
        self.assertNotIn('A13_WORKER',PROCESS_ROLES)
    def test_exact_plan_all_roles(self):
        for name in PROCESS_ROLES:
            self.assertEqual(read_plan(json.dumps(valid(name)).encode()).process,name)
    def test_plan_denials(self):
        for key,bad in [('process','arbitrary.module'),('scopeGeneration',True),('generation',0),('sourceManifestSHA256','0'*64),('database','postgres/other'),('actor','subject-one'),('roleJobSHA256','wrong')]:
            with self.subTest(key=key):
                with self.assertRaises(StartupBlocked):read_plan(json.dumps({**valid(),key:bad}).encode())
        for raw in (json.dumps({**valid(),'providerKey':'must-not-enter'}).encode(),b'{"process":"A01_WORKER","process":"GM_WORKER"}'):
            with self.assertRaises(StartupBlocked):read_plan(raw)
    def test_dsn_strict(self):
        raw=b'host=127.0.0.1 dbname=smarton_fixture port=55432 user=a01_plan_reader password='+b'x'*48+b' sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem'
        self.assertEqual(parse_dsn(raw,'a01_plan_reader','smarton_fixture')['connect_timeout'],'3')
        for bad in (raw.replace(b'verify-full',b'require'),raw+b' options=-csearch_path=public',raw.replace(b'a01_plan_reader',b'postgres'),raw.replace(b'smarton_fixture',b'postgres'),raw.replace(b'127.0.0.1',b'host1,host2')):
            with self.assertRaises(StartupBlocked):parse_dsn(bad,'a01_plan_reader','smarton_fixture')
if __name__=='__main__':unittest.main()
