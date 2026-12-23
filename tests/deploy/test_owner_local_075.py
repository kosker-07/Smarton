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
        self.assertNotIn('ports',s['proxy'])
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
        self.assertIn('exec sudo python3 -I',script)
        self.assertIn('not d["HostConfig"]["PortBindings"]',script)
        self.assertIn('set(networks)=={"smarton-owner-local-075_edge"}',script)
        self.assertIn('SMARTON_LOCAL_075_PROXY_BUILT_ID',script)
        self.assertIn("curl -q --noproxy",script)
        relay=(BASE/'local-loopback-075.py').read_text()
        self.assertIn("LISTEN=('127.0.0.1',443)",relay)
        self.assertIn("UPSTREAM=('172.29.241.2',8443)",relay)
        self.assertLess(relay.index('service.server_bind()'),relay.index('os.setuid(65534)'))
        self.assertLess(relay.index('os.setuid(65534)'),relay.index('service.server_activate()'))
        self.assertLess(relay.index("SLOTS.acquire(blocking=False)"),relay.index("super().process_request(request,client_address)"))
        compile(relay,str(BASE/'local-loopback-075.py'),'exec')
        subprocess.run(['sh','-n',str(BASE/'local-owner-075.sh')],check=True)
    def test_bootstrap_identity_before_credentials(self):
        src=(BASE/'local-bootstrap-075.py').read_text()
        self.assertLess(src.index("local.identity(db,marker['clusterId'])"),src.index("passwords={r:profile_secret"))
        self.assertLess(src.index("existing canonical roles"),src.index("CREATE ROLE"))
        compile(src,str(BASE/'local-bootstrap-075.py'),'exec')
if __name__=='__main__':unittest.main()
