import pathlib,subprocess,unittest
from deploy.smarton.railway_private_network import render_hba
SCRIPT=pathlib.Path(__file__).resolve().parents[2]/'deploy/smarton/railway-pg-entry.sh'
class EntryTest(unittest.TestCase):
    def test_shell_parse_and_unconfigured_fail(self):
        subprocess.run(['sh','-n',str(SCRIPT)],check=True)
        r=subprocess.run(['sh',str(SCRIPT)],env={'PATH':'/usr/bin:/bin'},capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
        self.assertEqual(r.stderr,'SMARTon private PostgreSQL configuration rejected\n')
    def test_empty_override_name_rejected(self):
        for name in ('POSTGRES_PASSWORD','POSTGRES_HOST_AUTH_METHOD','POSTGRES_INITDB_WALDIR','PGOPTIONS','PGPASSWORD','DATABASE_URL','DATABASE_X','OPENAI_API_KEY','HIGGSFIELD_API_KEY','SMARTON_UNEXPECTED'):
            env={'PATH':'/usr/bin:/bin','SMARTON_RAILWAY_PG_ENABLE':'1',name:''}
            r=subprocess.run(['sh',str(SCRIPT)],env=env,capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(r.stderr,'SMARTon private PostgreSQL configuration rejected\n')
    def test_exact_awk_hba_validator(self):
        code=SCRIPT.read_text().split("awk '\n",1)[1].split("' /deployment/pg_hba.conf",1)[0]
        base=render_hba(['10.7.8.0/24','fd12:3456:789a:1::/64'])
        def checks(data):return subprocess.run(['awk',code],input=data,text=True,capture_output=True).returncode
        self.assertEqual(checks(base),0)
        for bad in (base.replace('10.7.8.0/24','10.0.0.0/8'),base.replace('fd12:3456:789a:1::/64','::/0'),base.replace('scram-sha-256','trust',1),base.replace('smarton all 10.','all all 10.'),base+'hostssl all all 0.0.0.0/0 trust\n',base.replace('host all all ::/0 reject\n','')):
            self.assertNotEqual(checks(bad),0)
if __name__=='__main__':unittest.main()
