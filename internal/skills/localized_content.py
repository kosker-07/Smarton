"""Controlled five-language copy assembly from trusted approved fragments.

The model selects references only; it cannot add free-form factual claims,
prices, links, contact details or publish actions. A trusted private content
registry supplies exact already-reviewed translations, not model text. This
is a draft-only path, not a substitute for independent semantic/brand review.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import unicodedata
from types import MappingProxyType

from .loader import checked_json, ContractDenied

_LOCALES=("en","ru","uk","tr","ar")
_ID=re.compile(r"[A-Za-z0-9_-]{1,96}",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}",re.ASCII)
_KINDS=frozenset(("headline","body","cta"))
_CLASS=frozenset(("approved_product_fact","approved_offer","approved_nonclaim","approved_brand_slogan"))
_SLOGAN="PLAY, ENJOY & LEARN"
_MAX_TOTAL=24000
_URI=re.compile(r"(?:https?://|www\.|(?:https?|ftp|file|javascript|data|mailto|tel):)",re.IGNORECASE)
_DOMAIN=re.compile(r"(?<![\w-])(?:[\w-]+\.)+[A-Za-z]{2,63}\b",re.UNICODE)
_PHONE=re.compile(r"(?<!\w)\+?\d(?:[\s().-]*\d){6,}(?!\w)",re.UNICODE)

def _id(x):return type(x) is str and _ID.fullmatch(x) is not None
def _sha(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _text(x,limit=600):
    # Private approved registry is itself trusted; fail closed on control
    # characters, invisible format overrides, raw URLs or fields for contacts.
    if type(x) is not str or not 1<=len(x)<=limit or x!=x.strip():
        return False
    if unicodedata.normalize("NFC",x)!=x:
        return False
    if any(unicodedata.category(c) in ("Cc","Cf","Cs","Co","Cn","Zl","Zp") for c in x):
        return False
    # Defense in depth for obvious links/contact-like strings; a syntactic
    # filter cannot establish that natural-language text is PII-free.
    folded=x.casefold()
    return (not any(c in x for c in ("<",">","@","[","]","{","}","`"))
            and not _URI.search(folded) and not _DOMAIN.search(folded)
            and not _PHONE.search(folded))

def _canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")

@dataclass(frozen=True,slots=True,repr=False)
class ApprovedFragment:
    """Exact private, independently approved localized fragment only."""
    fragment_id:str
    tenant:str
    locale:str
    kind:str
    classification:str
    text:str
    source_sha256:str
    approval_sha256:str
    expires_at:int
    adult_audience:bool

    def __post_init__(self):
        if (not _id(self.fragment_id) or not _id(self.tenant) or self.locale not in _LOCALES or
            self.kind not in _KINDS or self.classification not in _CLASS or not _text(self.text) or
            not _sha(self.source_sha256) or not _sha(self.approval_sha256) or
            type(self.expires_at) is not int or not 0<self.expires_at<2**53 or self.adult_audience is not True):
            raise ContractDenied("invalid_fragment")
        if self.classification=="approved_brand_slogan" and self.text!=_SLOGAN:
            raise ContractDenied("brand_slogan")

    @property
    def digest(self):
        return sha256(_canonical({"id":self.fragment_id,"tenant":self.tenant,"locale":self.locale,
            "kind":self.kind,"classification":self.classification,"text":self.text,
            "source":self.source_sha256,"approval":self.approval_sha256,
            "expires_at":self.expires_at,"adult_audience":self.adult_audience})).hexdigest()


@dataclass(frozen=True,slots=True,repr=False)
class Draft:
    digest:str
    content:bytes
    state:str="REVIEW_PENDING"


class LocalizedCopyAuthority:
    """Trusted registry and policy pin; no public or model-supplied inventory.

    Each private fragment was already semantically and linguistically vetted
    by the owner-approved registry authority. The audit sink must record
    exact selected reference/digest pairs prior to disclosure. A trusted
    current-manifest reader must confirm the exact authority pin before and after
    that audit. Durable final job/evidence authorization is separately required. The resulting
    assembled batch is only a draft and requires independent A15 review.
    """
    def __init__(self,*,tenant,campaign,approved_policy_sha256,fragments,expected_manifest_sha256,clock,current_manifest,audit):
        if (not _id(tenant) or not _id(campaign) or not _sha(approved_policy_sha256) or
            not _sha(expected_manifest_sha256) or type(fragments) is not tuple or not 1<=len(fragments)<=512 or
            not callable(clock) or not callable(current_manifest) or not callable(audit)):
            raise ContractDenied("copy_configuration")
        records={}
        for f in fragments:
            if type(f) is not ApprovedFragment or f.tenant!=tenant or f.fragment_id in records:
                raise ContractDenied("fragment_scope")
            records[f.fragment_id]=f
        pin=sha256(_canonical({"tenant":tenant,"campaign":campaign,"policy":approved_policy_sha256,
                               "fragments":sorted((k,v.digest) for k,v in records.items())})).hexdigest()
        if pin!=expected_manifest_sha256:raise ContractDenied("copy_manifest_pin")
        self._tenant,self._campaign,self._policy,self._pin=tenant,campaign,approved_policy_sha256,pin
        self._fragments=MappingProxyType(records);self._clock=clock;self._current=current_manifest;self._audit=audit

    def assemble(self,raw):
        """Only exact references, exactly five locales, no model text/claims."""
        v=checked_json(raw,limit=16384)
        if (type(v) is not dict or set(v)!={"schema","campaign","variants"} or
            type(v["schema"]) is not int or v["schema"]!=1 or v["campaign"]!=self._campaign or
            type(v["variants"]) is not list or len(v["variants"])!=len(_LOCALES)):
            raise ContractDenied("copy_shape")
        try:
            if self._current()!=self._pin:raise ValueError()
        except Exception:
            raise ContractDenied("copy_authority_changed") from None
        now=self._clock()
        if type(now) is not int or not 0<now<2**53:
            raise ContractDenied("copy_clock")
        rows={};selected=set()
        def resolve(ref,locale,kind):
            if not _id(ref):raise ContractDenied("fragment_reference")
            f=self._fragments.get(ref)
            if f is None or f.locale!=locale or f.kind!=kind or f.expires_at<=now:
                raise ContractDenied("fragment_unavailable")
            selected.add(ref)
            return f
        for row in v["variants"]:
            if type(row) is not dict or set(row)!={"locale","headline","body","cta"}:
                raise ContractDenied("copy_variant")
            locale=row["locale"]
            if type(locale) is not str or locale not in _LOCALES or locale in rows:
                raise ContractDenied("copy_locale")
            body=row["body"]
            if type(body) is not list or not 1<=len(body)<=4 or any(not _id(ref) for ref in body) or len(set(body))!=len(body):
                raise ContractDenied("copy_body")
            headline=resolve(row["headline"],locale,"headline")
            fragments=[resolve(ref,locale,"body") for ref in body]
            cta=resolve(row["cta"],locale,"cta")
            rows[locale]={"locale":locale,"headline":headline.text,"body":[f.text for f in fragments],
                          "cta":cta.text,"references":[headline.fragment_id,*body,cta.fragment_id]}
        if set(rows)!=set(_LOCALES):
            raise ContractDenied("copy_locale")
        result={"schema":1,"campaign":self._campaign,"policy_sha256":self._policy,
                "manifest_sha256":self._pin,"audience":"adult_guardians","brand_slogan":_SLOGAN,
                "variants":[rows[k] for k in _LOCALES],"status":"REVIEW_PENDING"}
        encoded=_canonical(result)
        if len(encoded)>_MAX_TOTAL:raise ContractDenied("copy_size")
        digest=sha256(encoded).hexdigest()
        receipt={"action":"COPY_DRAFT_ASSEMBLED","tenant":self._tenant,"campaign":self._campaign,
                 "policy_sha256":self._policy,"manifest_sha256":self._pin,"draft_sha256":digest,
                 "references":[{"id":k,"digest":self._fragments[k].digest} for k in sorted(selected)]}
        try:
            if self._audit(receipt) is not True:raise ValueError()
            # If the review/audit call takes long enough to cross expiration,
            # don't deliver an obsolete draft even after acknowledgement.
            if self._current()!=self._pin:raise ValueError()
            end=self._clock()
            if type(end) is not int or end<now or any(self._fragments[k].expires_at<=end for k in selected):
                raise ValueError()
        except Exception:
            raise ContractDenied("copy_audit_or_expiry") from None
        return Draft(digest,encoded)
