import importlib.util
from pathlib import Path
import tempfile,unittest
P=Path(__file__).resolve().parents[2]/'deploy/smarton/local_reader_074.py'
S=importlib.util.spec_from_file_location('local_reader_074',P)
mod=importlib.util.module_from_spec(S);S.loader.exec_module(mod)

class LocalReader(unittest.TestCase):
    def test_exact_guard(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for r in mod.READERS:(root/('smarton-local-074-'+r.replace('_','-')+'-password')).touch()
            flags={'SMARTON_LOCAL_074_ENABLE':'1','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_OIDC_ENABLE':'1'}
            for f in mod.READERS.values():flags.update({f+'_ENABLE':'1',f+'_READ_AUTHORIZED':'1'})
            def read(p,allowed):
                self.assertEqual(allowed,{(0,65534,0o440)})
                return p.name+'-test'
            kw={'profile':'local','database':mod.LOCAL_DB,'host':mod.LOCAL_HOST,'admin':mod.LOCAL_ADMIN,'existing_passwords':{},'root':root,'load_secret':read}
            self.assertEqual(set(mod.customer_reader_passwords(flags,**kw)),set(mod.READERS))
            for k,v in [('profile','production'),('database','smarton'),('host','smarton-db'),('admin','smarton_admin')]:
                with self.assertRaises(ValueError):mod.customer_reader_passwords(flags,**{**kw,k:v})
            for k,v in [('SMARTON_LOCAL_074_ENABLE','0'),('SMARTON_PROVIDER_MODE','customer_api_key'),('SMARTON_DELIVERY_AUTHORIZED','1'),('SMARTON_GA4_ENABLE','1'),('SMARTON_OIDC_ENABLE','0'),('SMARTON_GM_READINESS_READ_AUTHORIZED','0')]:
                with self.assertRaises(ValueError):mod.customer_reader_passwords({**flags,k:v},**kw)
            (root/'smarton-local-074-operator-password').touch()
            with self.assertRaises(ValueError):mod.customer_reader_passwords(flags,**kw)
            (root/'smarton-local-074-operator-password').unlink()
            with self.assertRaises(ValueError):mod.customer_reader_passwords(flags,**{**kw,'load_secret':lambda p,a:'reused'})

if __name__=='__main__':unittest.main()
