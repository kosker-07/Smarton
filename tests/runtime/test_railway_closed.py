import unittest
from internal.runtime.railway_closed import ClosedRailwayBoundary,validate_closed_env

class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        def runtime(env,start):
            self.calls.append(env)
            status='503 Service Unavailable' if env['PATH_INFO']=='/ready' else '200 OK'
            start(status,[]);return [b'real-runtime-placeholder-for-wrapper-test']
        self.boundary=ClosedRailwayBoundary(runtime,origin='https://example.up.railway.app',assets=['/customer/','/customer/main.mjs'])
    def call(self,path,**changes):
        env=dict(PATH_INFO=path,REQUEST_METHOD='GET',HTTP_HOST='example.up.railway.app');env.update(changes)
        result=[];self.boundary(env,lambda s,h:result.append((s,h)));return result[0][0]
    def test_fixed_routes(self):
        self.assertEqual(self.call('/'),'308 Permanent Redirect')
        for p in ['/customer/','/customer/main.mjs','/health']:
            self.assertEqual(self.call(p),'200 OK')
        self.assertEqual(self.call('/ready'),'503 Service Unavailable')
        self.assertEqual(len(self.calls),4)
    def test_no_customer_routes_or_callbacks(self):
        for p in ['/v1/jobs','/oidc/callback','/oidc/login','/customer/nope','/v1/snapshots/x','/v1/budgets/x']:
            self.assertEqual(self.call(p),'503 Service Unavailable')
        self.assertFalse(self.calls)
    def test_no_query_credentials_body_or_mutation(self):
        for k,v in [('HTTP_COOKIE','x'),('HTTP_AUTHORIZATION','x'),('HTTP_X_SMARTON_SESSION_VIEW','x')]:
            self.assertEqual(self.call('/customer/',**{k:v}),'503 Service Unavailable')
        for k,v in [('CONTENT_LENGTH','1'),('QUERY_STRING','x'),('HTTP_TRANSFER_ENCODING','chunked'),('CONTENT_TYPE','application/json')]:
            self.assertEqual(self.call('/customer/',**{k:v}),'400 Bad Request')
        self.assertEqual(self.call('/customer/',REQUEST_METHOD='POST'),'405 Method Not Allowed')
        self.assertFalse(self.calls)
    def test_host_fence_and_forwarded_ignored(self):
        self.assertEqual(self.call('/customer/',HTTP_HOST='wrong'),'421 Misdirected Request')
        self.assertEqual(self.call('/customer/',HTTP_HOST='healthcheck.railway.app'),'421 Misdirected Request')
        self.assertEqual(self.call('/health',HTTP_HOST='healthcheck.railway.app'),'200 OK')
        self.assertEqual(self.call('/customer/',HTTP_X_FORWARDED_PROTO='https',HTTP_FORWARDED='proto=https'),'200 OK')
        self.assertNotIn('HTTP_X_FORWARDED_PROTO',self.calls[-1]);self.assertNotIn('HTTP_FORWARDED',self.calls[-1])
    def test_strict_flags(self):
        env={'SMARTON_RAILWAY_CLOSED':'1','SMARTON_ORIGIN':'https://example.up.railway.app'}
        validate_closed_env(env)
        for k,v in [('SMARTON_OIDC_ENABLE','1'),('SMARTON_GA4_ENABLE','1'),('SMARTON_DELIVERY_AUTHORIZED','1'),('SMARTON_DB_ADMIN','x'),('SMARTON_PROFILE_ENABLE','1'),('PORT','123'),('PGHOST','x'),('DATABASE_URL','x'),('OPENAI_API_KEY','x'),('HIGGSFIELD_API_KEY','x')]:
            with self.assertRaises(ValueError):validate_closed_env(dict(env,**{k:v}))

if __name__=='__main__': unittest.main()
