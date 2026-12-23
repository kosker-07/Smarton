import sys,unittest,dataclasses
from datetime import datetime,timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.connectors.play_store_performance import *
NOW=int(datetime(2026,12,23,tzinfo=timezone.utc).timestamp())
A=ApprovedReport("tenant","subject","app",1,"pubsite_prod_rev_123","com.example.app","TR","2026-12-20","play-key",NOW+3600,b"a"*32,b"b"*32)
TOKEN=ScopedToken("x"*30,SCOPE,NOW+300,A.credential_ref)
H=",".join(HEADER)+"\n"
ROW="2026-12-20,com.example.app,TR,25,100,0.25\n"
RAW=(H+ROW+"2026-12-20,com.example.app,US,30,100,0.3\n").encode("utf-16")
class Test(unittest.TestCase):
 def test_utf16_and_utf8(self):
  self.assertEqual(parse(RAW,A),(25,100));self.assertEqual(parse((H+ROW).encode(),A),(25,100))
 def test_country_not_summed(self):
  self.assertEqual(parse(RAW,A),(25,100))
  with self.assertRaises(ValueError):parse(RAW,dataclasses.replace(A,country="GB"))
 def test_bad_csv(self):
  for row in (ROW+ROW,ROW.replace("com.example.app","com.other.app"),ROW.replace("2026-12-20","2026-11-20"),ROW.replace(",25,",",5,"),ROW.replace(",100,",",21,"),ROW.replace("0.25","=SUM(1)"),ROW.replace(",25,",",-1,"),ROW.replace(",25,",",9007199254740992,"),ROW.strip()+",junk\n"):
   with self.subTest(row=row),self.assertRaises(ValueError):parse((H+row).encode(),A)
 def test_zero_vs_missing(self):
  self.assertEqual(parse((H+ROW.replace(",25,100,0.25",",0,0,0")).encode(),A),(0,0))
  with self.assertRaises(ValueError):parse(H.encode(),A)
 def test_bad_approval(self):
  for a in (dataclasses.replace(A,bucket="evil.test"),dataclasses.replace(A,package="../evil"),dataclasses.replace(A,expires_at=NOW),dataclasses.replace(A,adult_only_attestation_sha=bytes(32)),dataclasses.replace(A,single_app_access_attestation_sha=b""),dataclasses.replace(A,day="2026-12-22")):
   self.assertFalse(approved(a,NOW))
 def test_exact_transport_and_receipt(self):
  calls=[]
  client=PlayReportClient(lambda r:TOKEN,enabled=True,transport=lambda p,k:calls.append((p,k)) or RAW,clock=lambda:NOW)
  receipt=client.collect(A,lambda:A)
  self.assertEqual(calls,[("/storage/v1/b/pubsite_prod_rev_123/o/stats%2Fstore_performance%2Fstore_performance_com.example.app_202612_country.csv?alt=media",TOKEN.value)])
  self.assertEqual((receipt.country,receipt.acquisitions,receipt.visitors),("TR",25,100))
  self.assertEqual(receipt.response_sha,digest(RAW));self.assertNotIn(TOKEN.value.encode(),receipt.payload)
  self.assertNotIn(b"com.example.app",receipt.payload)
  self.assertNotIn(b'US',receipt.payload)
 def test_disabled_and_wrong_token_never_call(self):
  for enabled,token in ((False,TOKEN),(True,dataclasses.replace(TOKEN,scope="https://www.googleapis.com/auth/cloud-platform")),(True,dataclasses.replace(TOKEN,credential_ref="wrong"))):
   calls=[]
   with self.assertRaises(ValueError):PlayReportClient(lambda r:token,enabled=enabled,transport=lambda *a:calls.append(a),clock=lambda:NOW).collect(A,lambda:A)
   self.assertEqual(calls,[])
 def test_revocation_before_and_after_io(self):
  for approvals in ([None],[A,None],[A,A,None]):
   calls=[];it=iter(approvals)
   client=PlayReportClient(lambda r:TOKEN,enabled=True,transport=lambda *args:calls.append(1) or RAW,clock=lambda:NOW)
   with self.assertRaisesRegex(ValueError,"^Play aggregate unavailable$"):client.collect(A,lambda:next(it))
   self.assertEqual(len(calls),int(len(approvals)==3))
 def test_fixture_cannot_persist(self):
  class Repo:
   def current(self,*a):raise AssertionError("not allowed")
   def append_if_current(self,*a):raise AssertionError("not allowed")
  self.assertIsNone(PlayCollectionService(PlayReportClient(lambda r:TOKEN,enabled=True,transport=lambda *a:RAW),Repo(),enabled=True).collect("tenant","subject","app"))
 def test_provider_error_redacted(self):
  def transport(*a):raise RuntimeError("secret")
  c=PlayReportClient(lambda r:TOKEN,enabled=True,transport=transport,clock=lambda:NOW)
  with self.assertRaisesRegex(ValueError,"^Play aggregate unavailable$"):c.collect(A,lambda:A)
if __name__=="__main__":unittest.main()
