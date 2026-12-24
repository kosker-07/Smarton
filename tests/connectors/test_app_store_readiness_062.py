import json,unittest
from dataclasses import replace
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import jwt
from internal.connectors.app_store_readiness import *
from internal.connectors.app_store_readiness import _https,_parse
from internal.connectors.read_broker import Grant
NOW=1798027200
B=ASCBinding('tenant','subject','acct','123456789',7,'fixture-ref')
G=Grant('tenant','subject','app_store_connect','acct',frozenset({'app:read:firstTimeDownloads'}),True,True,NOW+600,7)
PATH='/v1/apps/123456789/analyticsReportRequests'
KEY=ec.generate_private_key(ec.SECP256R1())
K=ASCReadKey('tenant','subject','acct','fixture-ref','77a6670d-d332-402a-88bc-8f32949e4660','ABCDEFG123',KEY.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode(),'SALES_AND_REPORTS')
def doc(active=True):
    return {'data':[{'type':'analyticsReportRequests','id':'e52d247d-9183-4ee4-afa6-89c2f6066df8','attributes':{'accessType':'ONGOING','stoppedDueToInactivity':not active},'links':{'self':'https://evil.invalid/not-followed'}}],'links':{'self':'https://api.appstoreconnect.apple.com'+PATH},'meta':{'paging':{'total':1,'limit':50}}}
def enc(o):return json.dumps(o).encode()
class Tests(unittest.TestCase):
    def test_scoped_es256_existing_request_no_metrics(self):
        calls=[]
        def send(path,token):
            calls.append(path)
            self.assertEqual(jwt.get_unverified_header(token),{'alg':'ES256','kid':'ABCDEFG123','typ':'JWT'})
            claims=jwt.decode(token,KEY.public_key(),algorithms=['ES256'],audience='appstoreconnect-v1',options={'verify_exp':False,'verify_iat':False})
            self.assertEqual(claims,{'iss':K.issuer,'iat':NOW,'exp':NOW+300,'aud':'appstoreconnect-v1','scope':['GET '+PATH]})
            return enc(doc())
        c=AppStoreReadinessClient(lambda _:K,enabled=True,transport=send,clock=lambda:NOW)
        result=c.inspect(B,G,authorize=lambda:True)
        self.assertFalse(c.actual_transport);self.assertEqual(calls,[PATH]);self.assertEqual(result.state,'ONGOING_REQUEST_EXISTS')
        self.assertFalse(hasattr(result,'downloads'));self.assertFalse(hasattr(result,'report_id'))
    def test_no_request_not_zero_downloads(self):
        d=doc(False);self.assertEqual(_parse(enc(d),PATH),'NO_ACTIVE_REQUEST')
        d['data']=[];d['meta']['paging']['total']=0;self.assertEqual(_parse(enc(d),PATH),'NO_ACTIVE_REQUEST')
    def test_mismatch_pagination_malformed_rejected(self):
        for mutate in (lambda d:d['links'].update(self='https://evil.invalid'),lambda d:d['links'].update(next='https://evil.invalid'),lambda d:d['meta']['paging'].update(total=2),lambda d:d['data'].append(d['data'][0]),lambda d:d['data'][0]['attributes'].update(stoppedDueToInactivity=1)):
            d=doc();mutate(d)
            with self.assertRaises(ValueError):_parse(enc(d),PATH)
    def test_disabled_wrong_grant_and_admin_key_no_request(self):
        for b,g,k,enabled in ((B,G,K,False),(replace(B,tenant='foreign'),G,K,True),(B,replace(G,generation=2),K,True),(B,G,replace(K,provisioned_role='ADMIN'),True),(B,G,replace(K,account='other'),True)):
            sent=[];c=AppStoreReadinessClient(lambda _:k,enabled=enabled,transport=lambda *a:sent.append(a),clock=lambda:NOW)
            with self.assertRaises(ValueError):c.inspect(b,g,authorize=lambda:True)
            self.assertEqual(sent,[])
    def test_revocation_after_response(self):
        n=0
        def authorize():
            nonlocal n;n+=1;return n<3
        c=AppStoreReadinessClient(lambda _:K,enabled=True,transport=lambda *_:enc(doc()),clock=lambda:NOW)
        with self.assertRaises(ValueError):c.inspect(B,G,authorize=authorize)
    def test_fixed_path_no_download_no_create_no_redirect(self):
        with patch('internal.connectors.app_store_readiness._bounded_json_https') as transport:
            for path in ('https://evil.invalid','/v1/analyticsReportRequests','/v1/apps/123/analyticsReportRequests?x=1','/v1/apps/123'):
                with self.assertRaises(ValueError):_https(path,'x.y.z')
            transport.assert_not_called()
if __name__=='__main__':unittest.main()
