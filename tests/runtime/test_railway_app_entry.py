import base64,importlib.util,pathlib,subprocess,tempfile,unittest
P=pathlib.Path(__file__).resolve().parents[2]/'deploy/smarton/railway-app-entry.py'
spec=importlib.util.spec_from_file_location('railway_app_entry',P);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class CAInstallTest(unittest.TestCase):
    def test_db_backed_empty_override_names(self):
        import sys
        root=P.parents[2];sys.path.insert(0,str(root))
        from internal.runtime.railway_closed_db import validate_closed_env
        roles=['snapshot_reader'];env={'SMARTON_RAILWAY_CLOSED':'1','SMARTON_ORIGIN':'https://example.up.railway.app','SMARTON_DATABASE':'smarton','SMARTON_OIDC_ENABLE':'0','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0','SMARTON_DB_SNAPSHOT_READER':'not-a-real-dsn'}
        validate_closed_env(env,roles)
        for name in ('DATABASE_URL','DATABASE_FOO','OPENAI_API_KEY','HIGGSFIELD_API_KEY','POSTGRES_PASSWORD','PGHOST'):
            with self.assertRaises(ValueError):validate_closed_env(dict(env,**{name:''}),roles)
    def test_actual_ca_parse_exclusive_write(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);crt=root/'ca.crt';key=root/'ca.key'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=disposable fixture CA','-keyout',str(key),'-out',str(crt)],check=True,capture_output=True)
            p=root/'mounted';encoded=base64.b64encode(crt.read_bytes()).decode()
            mod.install_ca(encoded,p)
            self.assertEqual(p.stat().st_mode&0o777,0o400);self.assertEqual(p.read_bytes(),crt.read_bytes())
            with self.assertRaises(FileExistsError):mod.install_ca(encoded,p)
            with self.assertRaises(ValueError):mod.install_ca(base64.b64encode(key.read_bytes()).decode(),root/'not-a-ca')
            self.assertFalse((root/'not-a-ca').exists())
if __name__=='__main__':unittest.main()
