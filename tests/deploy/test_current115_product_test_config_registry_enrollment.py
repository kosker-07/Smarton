"""Only isolated synthetic fixture; no DB, provider or real key."""
import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_config_registry_enrollment as m

class Cases(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.scope=m.FixtureReviewScope("tenant","subject","reviewer","authorizer","owner","operator","worker","1"*48,"a"*64,"b"*64,"c"*64,m.h(self.public),200,180)
        self.cfg=m.OpenAIReviewedConfiguration("tenant","openai","gpt-approved-test","d"*64,"e"*64,2000,1000,10000,10000,200)
        self.raw=m.enc(m.expected_record(self.scope,self.cfg,150))
    def invoke(self,**kw):
        return m.verify(**(dict(scope=self.scope,cfg=self.cfg,raw=self.raw,public=self.public,signature=self.key.sign(m.DOMAIN+self.raw),now=100,reviewer_membership=("tenant","reviewer","artifact_reviewer_A15",True))|kw))
    def test_exact_positive_registry_row(self):
        row,digest=self.invoke()
        self.assertEqual((row[0],row[1],row[3]),("tenant",self.cfg.commitment(),"reviewer"))
        self.assertEqual(m.h(row[2].encode()),row[1]);self.assertEqual(digest,m.h(self.raw))
    def test_wrong_key_config_reviewer_scope_expiry(self):
        for kw in (dict(public=b"x"*32),dict(cfg=replace(self.cfg,context_tokens=10000)),dict(scope=replace(self.scope,reviewer="owner")),dict(now=150),dict(reviewer_membership=("tenant","reviewer","artifact_reviewer_A15",False)),dict(scope=replace(self.scope,binding_sha="f"*64)),dict(signature=b"x"*64)):
            with self.assertRaises(Exception):self.invoke(**kw)
    def test_no_actual_registration(self):
        with self.assertRaises(Exception):m.enroll_actual()

    def test_isolated_atomic_once_registry_prototype(self):
        # SQLite memory DB only: existing row's exact four column shape,
        # unique decision replay fence, all-or-nothing approval consumption.
        import sqlite3
        row,digest=self.invoke()
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE registry(tenant_id TEXT,configuration_sha TEXT,config_body TEXT,reviewed_by TEXT,PRIMARY KEY(tenant_id,configuration_sha))")
            db.execute("CREATE TABLE used(approval_sha TEXT PRIMARY KEY)")
            def consume():
                with db:
                    db.execute("INSERT INTO used VALUES(?)",(digest,))
                    db.execute("INSERT INTO registry VALUES(?,?,?,?)",row)
            consume()
            with self.assertRaises(sqlite3.IntegrityError):consume()
            self.assertEqual(db.execute("SELECT * FROM registry").fetchall(),[row])
            self.assertEqual(db.execute("SELECT * FROM used").fetchall(),[(digest,)])
