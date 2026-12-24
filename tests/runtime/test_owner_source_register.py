import io,json,secrets,unittest
from internal.auth.owner_password_session import digest
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER
from internal.runtime.owner_source_register import SOURCES,parse_register,response_rows
from internal.runtime.railway_owner_ingress_081 import route_ok

def row(**overrides):return dict(source='ga4',information='requested',interactive='not_verified',api='not_verified',evidence='reported',as_of='2026-01-01T00:00:00Z',facts=['api_not_verified'])|overrides

def raw(rows):return json.dumps({'version':1,'rows':rows})

def complete_register_fixture():
    # Representative controlled evidence labels, never actual customer IDs or credentials.
    return [
        row(source='marketing_brief',information='received',interactive='not_applicable',api='not_applicable',evidence='source_verified',facts=['buyer_parents_only']),
        row(source='creative_assets',information='received',interactive='not_applicable',api='not_applicable',evidence='source_verified',facts=['official_logo_mascot']),
        row(source='pricing',information='received',interactive='not_applicable',api='not_applicable',evidence='source_verified',facts=['no_promotions_supplied']),
        row(source='firebase',information='received',interactive='verified',evidence='source_verified',facts=['interactive_viewer','ga4_link_seen_no_apps','no_google_ads_link']),
        row(source='ga4',information='received',interactive='verified',evidence='source_verified',facts=['api_not_verified','interactive_viewer_no_stream_seen']),
        row(source='google_play_console',information='received',interactive='verified',evidence='source_verified',facts=['interactive_access_no_api_grant']),
        row(source='apple_developer',interactive='pending',facts=['invite_renewed_sign_in_needed']),
        row(source='apple_ads',interactive='pending',facts=['invite_opened_password_needed']),
        row(source='google_ads',information='received',evidence='source_verified',facts=['no_accessible_account']),
        row(source='openai',api='requested',facts=['api_requested']),
        row(source='higgsfield',api='requested',facts=['api_requested']),
        row(source='deepseek',api='pending_smoke',facts=['pc_key_authorized_pending_smoke']),
        row(source='nvidia',api='pending_smoke',facts=['pc_key_authorized_pending_smoke']),
    ]

class Authority:
    def __init__(self):self.token=secrets.token_urlsafe(32);self.current=True;self.resolves=0;self.expire_after=None
    def resolve(self,t):self.resolves+=1;return self.current and t==self.token and (self.expire_after is None or self.resolves<=self.expire_after)
class Test(unittest.TestCase):
    def setUp(self):
        self.auth=Authority();self.app=OwnerPasswordBoundary(lambda e,s:[],self.auth,origin='https://smarton.example',username='owner',setup_digest=digest(secrets.token_urlsafe(32)),assets=[],source_register=parse_register(raw([row()])))
    def request(self,token=None,tls=True):
        out=[];env={'PATH_INFO':'/owner/source-register','REQUEST_METHOD':'GET','HTTP_HOST':'smarton.example','HTTP_COOKIE':OWNER+'='+token if token else '', 'smarton.gateway.peer_verified':tls,'wsgi.url_scheme':'https','QUERY_STRING':'','CONTENT_LENGTH':'0','wsgi.input':io.BytesIO()};body=b''.join(self.app(env,lambda status,headers:out.append((status,dict(headers)))));return out[0][0],out[0][1],body
    def test_schema(self):
        self.assertEqual(parse_register(None),());r=response_rows(parse_register(raw([row()])))[0];self.assertEqual(r['facts'][0]['code'],'api_not_verified');self.assertNotIn('credential',json.dumps(r));self.assertEqual(len(parse_register(raw([row(source='firebase',information='received',interactive='verified',api='not_verified',evidence='source_verified',facts=['interactive_viewer'])]))),1)
        for candidate in (raw([row(source='secret-account')]),raw([row(facts=['sk-secret'])]),raw([row(interactive='verified')]),raw([row(as_of='2026-99-01T00:00:00Z')]),raw([row(),row()]),raw([row(account_id='123')]),'{"version":1,"version":1,"rows":[]}',raw([row(evidence='not_verified')]),raw([row(api='verified',evidence='source_verified')]),raw([row(source='openai',interactive='verified',evidence='source_verified',facts=[])]),raw([row(source='firebase',interactive='verified',evidence='source_verified',facts=[])]),raw([row(source='google_play_console',interactive='not_verified',facts=['invite_valid_terms_pending'])]),raw([row(source='apple_developer',interactive='pending',facts=['invite_expired'])]),raw([row(source='apple_ads',interactive='pending',facts=['sign_in_rejected'])]),raw([row(source='openai',api='not_verified',facts=['api_requested'])]),raw([row(source='deepseek',api='not_verified',facts=['pc_key_authorized_pending_smoke'])])):
            with self.subTest(candidate=candidate),self.assertRaises(ValueError):parse_register(candidate)
    def test_private_typed_intake(self):
        # Deliberately synthetic cents, country selection and link code; no real intake prices.
        plans=[{'months':1,'currency':'USD','amount_cents':123},{'months':6,'currency':'USD','amount_cents':456},{'months':12,'currency':'USD','amount_cents':789}]
        price=row(source='pricing',information='received',interactive='not_applicable',api='not_applicable',evidence='source_verified',facts=['approved_current_intake_variants_unverified'],plans=plans)
        market=row(source='marketing_brief',information='received',interactive='not_applicable',api='not_applicable',evidence='source_verified',facts=['buyer_parents_only'],markets=['UA'],links=['website'])
        rr=response_rows(parse_register(raw([price,market])));self.assertEqual(rr[0]['plans'],plans);self.assertEqual(rr[1]['markets'],['UA']);self.assertEqual(rr[1]['links'][0]['url'],'https://smarton.biz/en/')
        for bad in (dict(price,plans=plans[:2]),dict(price,plans=[dict(plans[0],amount_cents=True),*plans[1:]]),dict(price,plans=[dict(plans[0],currency='EUR'),*plans[1:]]),dict(price,plans=[dict(plans[0],months=6),*plans[1:]]),dict(price,evidence='reported'),dict(market,markets=['UA','UA']),dict(market,markets=['INVALID']),dict(market,links=['https://evil.invalid/']),dict(market,links=['website','website']),dict(market,evidence='reported'),dict(row(),plans=plans)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):parse_register(raw([bad]))
    def test_an_account_that_can_be_opened_is_not_a_connection(self):
        def one(source,facts,**k):return row(source=source,facts=facts,information='received',evidence='source_verified',**k)
        seen=[one('firebase',['interactive_viewer','ga4_link_seen_no_apps','no_google_ads_link'],interactive='verified'),one('ga4',['api_not_verified','interactive_viewer_no_stream_seen'],interactive='verified'),
            one('google_play_console',['interactive_access_no_api_grant'],interactive='verified'),row(source='apple_developer',facts=['invite_renewed_sign_in_needed'],interactive='pending'),row(source='apple_ads',facts=['invite_opened_password_needed'],interactive='pending')]
        out=response_rows(parse_register(raw(seen)));self.assertEqual([(r['interactive'],r['api']) for r in out],[('verified','not_verified')]*3+[('pending','not_verified')]*2)
        for bad in (one('ga4',['api_not_verified'],interactive='verified'),one('google_play_console',['invite_valid_terms_pending'],interactive='verified'),one('google_play_console',['interactive_access_no_api_grant'],interactive='verified',api='requested'),
            row(source='google_play_console',facts=['interactive_access_no_api_grant'],interactive='pending'),row(source='apple_ads',facts=['invite_opened_password_needed'],interactive='sign_in_rejected'),one('apple_ads',['invite_opened_password_needed'],interactive='verified'),row(source='google_play_console',facts=['interactive_access_no_api_grant'],interactive='verified',information='received')):
            with self.subTest(bad=bad),self.assertRaises(ValueError):parse_register(raw([bad]))
        self.assertNotRegex(json.dumps(out),r'\d{6,}|com\.');self.assertTrue(all(f['tr'] and f['en'] for r in out for f in r['facts']))
    def test_google_ads_has_its_own_row(self):
        # No account to open is a fact of Google Ads itself, not of the Firebase link.
        mine=dict(source='google_ads',facts=['no_accessible_account'])
        out=response_rows(parse_register(raw([row(**mine)])))[0];self.assertEqual((out['source'],out['interactive'],out['api']),('google_ads','not_verified','not_verified'))
        for bad in (row(**mine,interactive='verified'),row(**mine,interactive='pending'),row(**mine,interactive='invite_expired'),row(**mine,interactive='sign_in_rejected'),row(**mine,api='requested'),row(source='firebase',facts=['no_accessible_account']),row(source='google_ads',facts=['no_google_ads_link'])):
            with self.subTest(bad=bad),self.assertRaises(ValueError):parse_register(raw([bad]))
    def test_all_thirteen_sources_through_authenticated_http(self):
        register=parse_register(raw(complete_register_fixture()))
        self.assertEqual(set(x['source'] for x in register),set(SOURCES))
        self.app=OwnerPasswordBoundary(lambda e,s:[],self.auth,origin='https://smarton.example',username='owner',setup_digest=digest(secrets.token_urlsafe(32)),assets=[],source_register=register)
        self.assertEqual(self.request()[0],'401 Unauthorized')
        status,headers,body=self.request(self.auth.token)
        self.assertEqual(status,'200 OK')
        self.assertEqual(headers['Cache-Control'],'no-store')
        doc=json.loads(body)
        self.assertFalse(doc['provider_data_live'])
        self.assertEqual(len(doc['rows']),13)
        self.assertEqual(doc['rows'],response_rows(register))
        self.assertEqual(sum(x['interactive']=='verified' for x in doc['rows']),3)
        self.assertEqual(sum(x['api']=='not_applicable' for x in doc['rows']),3)
        self.assertTrue(all(x['api']!='verified' for x in doc['rows']))
        self.auth.current=False
        self.assertEqual(self.request(self.auth.token)[0],'401 Unauthorized')
    def test_owner_gates(self):
        self.assertEqual(self.request()[0],'401 Unauthorized');self.assertEqual(self.request(secrets.token_urlsafe(32))[0],'401 Unauthorized');self.assertEqual(self.request(self.auth.token,tls=False)[0],'403 Forbidden')
        status,h,b=self.request(self.auth.token);r=json.loads(b);self.assertEqual(status,'200 OK');self.assertEqual(r['generation'],h['X-SMARTon-Owner-Generation']);self.assertFalse(r['provider_data_live']);self.assertEqual(r['rows'][0]['api'],'not_verified');self.assertEqual(h['Cache-Control'],'no-store')
        self.auth.current=False;self.assertEqual(self.request(self.auth.token)[0],'401 Unauthorized')
    def test_expiry_during_response(self):
        self.auth.expire_after=1;self.assertEqual(self.request(self.auth.token)[0],'401 Unauthorized')
    def test_edge_allowlist(self):
        self.assertTrue(route_ok('/owner/source-register','GET',[],True));self.assertFalse(route_ok('/owner/source-register','POST',[],True));self.assertFalse(route_ok('/owner/source-register?x=1','GET',[],True));self.assertFalse(route_ok('/owner/source-register','GET',[],False))
if __name__=='__main__':unittest.main()
