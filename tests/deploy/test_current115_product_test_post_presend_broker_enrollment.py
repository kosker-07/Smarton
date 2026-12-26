"""Pure metadata tests; no PostgreSQL, role, provider or actual enrollment."""
from dataclasses import replace
from hashlib import sha256
import unittest,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_post_presend_broker_enrollment as m

class Tests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.ob=m.CurrentPresendObservation(*[str(i%10)*64 for i in range(13)],
            "t","s","j","worker","launch",("owner","operator","worker","launch"),
            200000000,180,175,170,165,50000,1,10000,"PRESEND",1,"HELD",False,0,0,0,0,0)
        self.v={f:getattr(self.ob,f) for f in m.SHA_FIELDS if f!="public_sha"}
        self.v.update({f:getattr(self.ob,f) for f in ("tenant","subject","job","worker_actor","launch_reviewer","original_deadline_us","lease_until","owner_cap_micro","reservation_amount_minor","request_cap_micro","generation")})
        self.v.update(purpose=m.PURPOSE,fixture_only=True,metadata_only=True,stage=m.STAGE,provider=m.PROVIDER,model=m.MODEL,broker_login=m.BROKER_ROLE,broker_actor="broker",independent_authorizer="authorizer",public_sha=sha256(self.public).hexdigest(),expires_at=160,epoch=1,**{k:False for k in m.FLAGS})
    def verify(self,v=None,ob=None,**kw):
        raw=m.canonical(self.v if v is None else v)
        args=dict(raw=raw,signature=self.key.sign(m.DOMAIN+raw),public=self.public,expected_decision_sha=sha256(raw).hexdigest(),expected_public_sha=sha256(self.public).hexdigest(),retired_public_shas=("a"*64,"b"*64),expected_authorizer="authorizer",expected_broker_actor="broker",current=self.ob if ob is None else ob,expected_history=m.HistoricalActorObservation("owner","operator","worker","launch"),now=100)
        args.update(kw);return m.validate_enrollment_metadata(**args)
    def test_comparison_never_authority(self):
        self.assertFalse(self.verify().execution_authorized)
        with self.assertRaises(Exception):m.enroll_one_post_presend(work_fd=None,intent_fd=None,intent_pin_fd=None)
    def test_current_scope_and_fresh_expiry(self):
        for ob in (replace(self.ob,current_state="RUNNING"),replace(self.ob,revoked=True),replace(self.ob,lease_until=159),replace(self.ob,budget_until=159),replace(self.ob,prior_enrollment_rows=1),replace(self.ob,prior_dispatch_rows=1)):
            with self.assertRaises(Exception):self.verify(ob=ob)
    def test_flags_actor_and_provider(self):
        for v in (dict(self.v,wire_authorized=True),dict(self.v,broker_actor="worker"),dict(self.v,model="other"),dict(self.v,epoch=2),dict(self.v,request_sha="f"*64),dict(self.v,expires_at=166)):
            with self.assertRaises(Exception):self.verify(v)
    def test_signature_and_retired_key(self):
        with self.assertRaises(Exception):self.verify(signature=b"0"*64)
        with self.assertRaises(Exception):self.verify(retired_public_shas=(sha256(self.public).hexdigest(),"b"*64))

    def test_historical_actor_completeness(self):
        for actors in ((),("owner","worker","launch"),("owner","operator","launch"),("owner","operator","worker","launch","launch")):
            with self.assertRaises(Exception):self.verify(ob=replace(self.ob,historical_actors=actors))
        with self.assertRaises(Exception):self.verify(expected_history=m.HistoricalActorObservation("owner","operator","worker","worker"))
        with self.assertRaises(Exception):self.verify(expected_history=m.HistoricalActorObservation("owner","operator","worker","launch",("configuration-reviewer",)))
    def test_duplicate_retired_public_key(self):
        with self.assertRaises(Exception):self.verify(retired_public_shas=("a"*64,"a"*64))

if __name__=="__main__":unittest.main()
