"""Source topology/commands only; not a Docker or HTTPS acceptance test."""
from pathlib import Path
import subprocess, unittest
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/'deploy/smarton'
class OwnerLocal075(unittest.TestCase):
    def test_compose_isolation(self):
        import yaml
        d=yaml.safe_load((BASE/'compose.owner-local-075.yaml').read_text())
        self.assertEqual(d['name'],'smarton-owner-local-075')
        s=d['services'];self.assertEqual(set(s),{'smarton-owner-local-074-db','operator','customer','proxy'})
        self.assertEqual(s['proxy']['ports'],['127.0.0.1:443:8443'])
        self.assertNotIn('ports',s['smarton-owner-local-074-db'])
        self.assertNotIn('ports',s['customer'])
        self.assertTrue(all(n['internal'] for n in d['networks'].values()))
        self.assertEqual(s['proxy']['networks']['edge']['ipv4_address'],'172.29.241.2')
        self.assertEqual(s['customer']['networks']['edge']['ipv4_address'],'172.29.241.3')
        customer=' '.join(s['customer']['volumes'])
        self.assertNotIn('operator',customer)
        self.assertNotIn('/db:',customer)
        self.assertNotIn('/web:',customer)
        self.assertEqual(s['customer']['environment']['SMARTON_DELIVERY_AUTHORIZED'],'0')
        self.assertEqual(s['customer']['environment']['SMARTON_GA4_ENABLE'],'0')
    def test_explicit_operator_then_start(self):
        script=(BASE/'local-owner-075.sh').read_text()
        self.assertLess(script.index('operator verify'),script.index('--no-deps customer'))
        self.assertIn('docker volume inspect smarton-owner-local-075_local-db-data',script)
        for cmd in ('docker ps -aq','docker network ls -q','docker volume ls -q'):
            self.assertIn(cmd+' --filter label=com.docker.compose.project=smarton-owner-local-075',script)
        self.assertIn('docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce',script)
        self.assertIn('SMARTON_LOCAL_075_PROXY_REVIEWED',script)
        self.assertNotIn('down -v',script)
        self.assertNotIn('curl -k',script)
        subprocess.run(['sh','-n',str(BASE/'local-owner-075.sh')],check=True)
    def test_bootstrap_identity_before_credentials(self):
        src=(BASE/'local-bootstrap-075.py').read_text()
        self.assertLess(src.index("local.identity(db,marker['clusterId'])"),src.index("passwords={r:profile_secret"))
        self.assertLess(src.index("existing canonical roles"),src.index("CREATE ROLE"))
        compile(src,str(BASE/'local-bootstrap-075.py'),'exec')
if __name__=='__main__':unittest.main()
