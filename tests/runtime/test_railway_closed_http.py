"""Actual HTTP integration; run on exact application checkout, closed index copied into built asset tree."""
import os
import threading
import unittest
from http.client import HTTPConnection
from wsgiref.simple_server import make_server,WSGIRequestHandler
from unittest.mock import patch
from internal.runtime.railway_closed import create_application

class FixtureHandler(WSGIRequestHandler):
    def log_message(self,*args):pass
    def get_environ(self):
        env=super().get_environ()
        # wsgiref supplies text/plain for absent header; real edge must not.
        if 'Content-Type' not in self.headers:env.pop('CONTENT_TYPE',None)
        return env

class RealHTTPTest(unittest.TestCase):
    def test_real_closed_runtime(self):
        with patch.dict(os.environ,{'SMARTON_RAILWAY_CLOSED':'1','SMARTON_ORIGIN':'https://example.up.railway.app','PORT':'8080'},clear=True):
            app=create_application()
        with make_server('127.0.0.1',0,app,handler_class=FixtureHandler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            try:
                cases=[('/','GET',{},308),('/customer/','GET',{},200),('/customer/main.mjs','GET',{},200),('/health','GET',{},200),('/ready','GET',{},503),('/v1/jobs','GET',{},503),('/oidc/callback','GET',{},503),('/customer/','POST',{},405),('/customer/','GET',{'Cookie':'bad'},503),('/customer/?secret=x','GET',{},400),('/customer/','GET',{'Host':'bad'},421),('/health','GET',{'Host':'healthcheck.railway.app'},200)]
                for path,method,headers,expected in cases:
                    with self.subTest(path=path,method=method,headers=headers):
                        conn=HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                        try:
                            conn.request(method,path,headers={'Host':'example.up.railway.app',**headers})
                            response=conn.getresponse();data=response.read()
                            self.assertEqual(response.status,expected)
                            self.assertIn('no-store',response.getheader('Cache-Control',''))
                            if path=='/customer/' and expected==200:
                                self.assertIn(b'NOT READY',data);self.assertIn(b'customer-root',data)
                            if path=='/ready':self.assertEqual(data,b'{}')
                        finally:conn.close()
            finally:server.shutdown();worker.join(3)

if __name__=='__main__':unittest.main()
