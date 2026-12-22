import json,unittest,hashlib
from dataclasses import replace
from internal.skills.localized_content import ApprovedFragment,LocalizedCopyAuthority,_canonical,_LOCALES
from internal.skills.loader import ContractDenied
D="a"*64
class LocalizedTest(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.fragments=tuple(ApprovedFragment(f"{lang}-{kind}","fixture",lang,kind,"approved_nonclaim",
             {"en":"Approved fixture","ru":"Проверено","uk":"Перевірено","tr":"Onaylı örnek","ar":"مثال معتمد"}[lang],
             D,"b"*64,200,True) for lang in _LOCALES for kind in ("headline","body","cta"))
        self.audit=[]
        self.plan={"schema":1,"campaign":"fixture","variants":[
            {"locale":lang,"headline":lang+"-headline","body":[lang+"-body"],"cta":lang+"-cta"} for lang in _LOCALES]}
    def make(self,fragments=None,audit=None,pin=None,clock=None,current=None):
        fragments=fragments if fragments is not None else self.fragments
        digest=hashlib.sha256(_canonical({"tenant":"fixture","campaign":"fixture","policy":D,
            "fragments":sorted((f.fragment_id,f.digest) for f in fragments)})).hexdigest()
        return LocalizedCopyAuthority(tenant="fixture",campaign="fixture",approved_policy_sha256=D,
            fragments=fragments,expected_manifest_sha256=pin or digest,clock=clock or (lambda:self.now),
            current_manifest=current or (lambda:digest),audit=audit or (lambda r:self.audit.append(r) or True))
    def assemble(self,plan=None,**kw):return self.make(**kw).assemble(_canonical(plan or self.plan))
    def test_five_locales_exact_draft_not_publish(self):
        result=self.assemble();payload=json.loads(result.content)
        self.assertEqual(result.state,"REVIEW_PENDING");self.assertEqual(payload["status"],"REVIEW_PENDING")
        self.assertEqual([x["locale"] for x in payload["variants"]],list(_LOCALES))
        self.assertEqual(payload["brand_slogan"],"PLAY, ENJOY & LEARN")
        self.assertEqual(result.digest,hashlib.sha256(result.content).hexdigest())
        self.assertEqual(self.audit[0]["draft_sha256"],result.digest)
        self.assertEqual(len(self.audit[0]["references"]),15)
        self.assertNotIn("Approved fixture",json.dumps(self.audit))
    def test_missing_duplicate_locale(self):
        for changes in (self.plan["variants"][:-1],self.plan["variants"][:-1]+[self.plan["variants"][0]]):
            with self.assertRaises(ContractDenied): self.assemble({**self.plan,"variants":changes})
    def test_cross_language_and_unapproved_claim(self):
        for change in ({"headline":"ru-headline"},{"body":["guaranteed-results"]},{"cta":"unknown-price"},{"publish":True},{"text":"Invented free count"}):
            variants=[{**self.plan["variants"][0],**change},*self.plan["variants"][1:]]
            with self.assertRaises(ContractDenied):self.assemble({**self.plan,"variants":variants})
        self.assertFalse(self.audit)
    def test_expired_and_audit_failure(self):
        self.now=200
        with self.assertRaises(ContractDenied):self.assemble()
        self.now=100
        with self.assertRaises(ContractDenied):self.assemble(audit=lambda _:False)
        def delay(_):self.now=200;return True
        with self.assertRaises(ContractDenied):self.assemble(audit=delay)
    def test_revoked_registry_during_audit_denied(self):
        pin=hashlib.sha256(_canonical({"tenant":"fixture","campaign":"fixture","policy":D,
            "fragments":sorted((f.fragment_id,f.digest) for f in self.fragments)})).hexdigest()
        current=[pin]
        def revoke(_):current[0]="d"*64;return True
        with self.assertRaises(ContractDenied):self.assemble(current=lambda:current[0],audit=revoke)
        with self.assertRaises(ContractDenied):self.assemble(current=lambda:None)
    def test_current_authority_callback_cannot_mask_expiry(self):
        pin=hashlib.sha256(_canonical({"tenant":"fixture","campaign":"fixture","policy":D,
            "fragments":sorted((f.fragment_id,f.digest) for f in self.fragments)})).hexdigest()
        calls=[0]
        def current():
            calls[0]+=1
            if calls[0]==2:self.now=200
            return pin
        with self.assertRaises(ContractDenied):self.assemble(current=current)
    def test_pin_wrong_tenant_and_duplicate(self):
        with self.assertRaises(ContractDenied):self.make(pin="c"*64)
        with self.assertRaises(ContractDenied):self.make(fragments=(replace(self.fragments[0],tenant="foreign"),)+self.fragments[1:])
        with self.assertRaises(ContractDenied):self.make(fragments=self.fragments+(self.fragments[0],))
    def test_registry_injection_and_brand(self):
        for text in ("javascript:<script>","https://example.invalid","HTTPS://example.invalid","WWW.example.invalid","example.invalid","Call +1 555 010 1234","[click](example.invalid)","javascript:alert(1)","admin@example.invalid","a\u202eb","bad\ntext","bad\u2028line"):
            with self.assertRaises(ContractDenied):replace(self.fragments[0],text=text)
        with self.assertRaises(ContractDenied):replace(self.fragments[0],classification="approved_brand_slogan")
        with self.assertRaises(ContractDenied):replace(self.fragments[0],adult_audience=False)
    def test_malformed_duplicate_and_unknown_fields(self):
        with self.assertRaises(ContractDenied):self.make().assemble(b'{"schema":1,"schema":1}')
        with self.assertRaises(ContractDenied):self.assemble({**self.plan,"publish":True})
if __name__=="__main__":unittest.main()
