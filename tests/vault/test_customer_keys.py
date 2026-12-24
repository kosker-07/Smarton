import unittest
from unittest.mock import Mock
from dataclasses import replace
from io import BytesIO
import json
from internal.vault.customer_keys import VaultCipher,VaultAdminRepository,ProviderMode,VaultSessionBinding,VaultConfiguration,select_mode
from internal.contracts.service import Context,Response,Service,Submission
from internal.contracts.http_boundary import HttpBoundary

FIXTURE="sk-synthetic-key-never-sent"
CTX=Context("tenant-a","viewer-a",True)
BINDING=VaultSessionBinding(b"b"*32,1,b"s"*32)
class VaultTests(unittest.TestCase):
    def setUp(self):
        self.cipher=VaultCipher(lambda v:{"v1":b"x"*32,"v2":b"y"*32}[v],"v1")
    def test_authenticated_ciphertext_and_scope(self):
        secret=self.cipher.encrypt("tenant-a",1,FIXTURE)
        self.assertNotIn(FIXTURE.encode(),secret.ciphertext)
        self.assertNotIn(FIXTURE,repr(secret))
        self.assertEqual(self.cipher.decrypt("tenant-a",secret),FIXTURE)
        for tenant,record in (("tenant-b",secret),("tenant-a",replace(secret,generation=2)),("tenant-a",replace(secret,version="v2")),
                              ("tenant-a",replace(secret,ciphertext=secret.ciphertext[:-1]+bytes([secret.ciphertext[-1]^1])))):
            with self.assertRaises(Exception):self.cipher.decrypt(tenant,record)
        other=self.cipher.encrypt("tenant-a",2,FIXTURE)
        self.assertNotEqual(secret.nonce,other.nonce);self.assertNotEqual(secret.ref,other.ref)
    def test_no_fallback_or_unapproved_delivery(self):
        conn=Mock()
        for mode,authorized in ((ProviderMode.LOCAL_CHATGPT,True),(ProviderMode.CUSTOMER_API_KEY,False)):
            repo=VaultAdminRepository(conn,self.cipher,expected_database="fixture",mode=mode,delivery_authorized=authorized)
            self.assertEqual(repo.handle(CTX,"rotate",{"apiKey":FIXTURE,"monthlyCapMinor":None}),Response(503))
        conn.assert_not_called()
        with self.assertRaises(ValueError):select_mode("fallback")
    def test_config_mode_no_fallback(self):
        local=VaultConfiguration.from_server_config({"providerMode":"local_chatgpt","deliveryAuthorized":True,"encryptionKeyVersion":"v1"})
        self.assertFalse(local.customer_key_enabled)
        delivery=VaultConfiguration.from_server_config({"providerMode":"customer_api_key","deliveryAuthorized":True,"encryptionKeyVersion":"v1"})
        self.assertTrue(delivery.customer_key_enabled)
        with self.assertRaises(ValueError):
            VaultConfiguration.from_server_config({"providerMode":"customer_api_key","deliveryAuthorized":True,"encryptionKeyVersion":None})
    def test_bad_scope_payload_and_cap_do_not_write(self):
        conn=Mock()
        repo=VaultAdminRepository(conn,self.cipher,expected_database="fixture",mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
        for body in ({"apiKey":FIXTURE,"monthlyCapMinor":True},{"apiKey":FIXTURE,"monthlyCapMinor":0},
                     {"apiKey":FIXTURE,"monthlyCapMinor":2**53},{"apiKey":FIXTURE,"monthlyCapMinor":None,"tenant":"other"},
                     {"apiKey":"not-valid","monthlyCapMinor":None}):
            self.assertEqual(repo.handle(CTX,"rotate",body),Response(400))
        self.assertEqual(repo.handle(replace(CTX,mfa=False),"rotate",{"apiKey":FIXTURE,"monthlyCapMinor":None}),Response(403))
        conn.assert_not_called()
    def test_vault_http_no_raw_bearer_or_secret_response(self):
        callback=Mock(return_value=Response(200,{"configured":True}))
        service=Service(lambda *_:Response(404),lambda *_:Submission.DENIED,lambda:True,lambda:True,vault_admin=callback)
        boundary=HttpBoundary(service,lambda _:CTX,"https://fixture.invalid")
        def invoke(mark=False):
            body=json.dumps({"apiKey":FIXTURE,"monthlyCapMinor":None}).encode()
            env={"REQUEST_METHOD":"POST","PATH_INFO":"/v1/admin/provider-key/rotate","QUERY_STRING":"",
                 "CONTENT_LENGTH":str(len(body)),"CONTENT_TYPE":"application/json","wsgi.input":BytesIO(body),
                 "HTTP_AUTHORIZATION":"Bearer synthetic-token-not-real"}
            if mark:env["smarton.vault_binding"]=BINDING
            result=[]
            response=b"".join(boundary(env,lambda status,headers:result.append((status,headers))))
            self.assertNotIn(FIXTURE.encode(),response)
            return int(result[0][0].split()[0]),json.loads(response)
        self.assertEqual(invoke(),(403,{}));callback.assert_not_called()
        self.assertEqual(invoke(True),(200,{"configured":True}))
        callback.return_value=Response(200,{"configured":True,"apiKey":FIXTURE})
        self.assertEqual(invoke(True),(503,{}))
