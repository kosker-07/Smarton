"""Bounded fixed-provider HTTP JSON framing checks.

Reject ambiguous metadata instead of relying on HTTP client first-header
selection. This is an application-level defense, not an HTTP parser patch.
No provider network access, credentials, or response body logging here.
"""
import re

def validated_headers(response):
    """Validate parser defects and bounded, syntactically safe raw headers."""
    try:
        if getattr(response.headers,"defects",None)!=[]:raise ValueError()
        headers=response.getheaders()
        if type(headers) is not list or len(headers)>128:raise ValueError()
        grouped={}
        for k,v in headers:
            if type(k) is not str or type(v) is not str or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",k) or any((ord(c)<32 and c!="\t") or ord(c)==127 for c in v):
                raise ValueError()
            grouped.setdefault(k.lower(),[]).append(v.strip(" \t"))
        return grouped
    except Exception:
        raise ValueError("provider framing") from None

def json_body_length(response,max_bytes):
    """Return declared Content-Length or None for a valid alternative framing."""
    if type(max_bytes) is not int or not 1<=max_bytes<=16*1024*1024:
        raise ValueError("provider framing")
    try:
        grouped=validated_headers(response)
        content=grouped.get("content-type",[])
        encoding=grouped.get("content-encoding",[])
        length=grouped.get("content-length",[])
        transfer=grouped.get("transfer-encoding",[])
        if len(content)!=1 or content[0].split(";",1)[0].strip().lower()!="application/json":raise ValueError()
        if len(encoding)>1 or (encoding and encoding[0].lower()!="identity"):raise ValueError()
        if len(length)>1 or len(transfer)>1 or (length and transfer):raise ValueError()
        if transfer:
            if transfer[0].lower()!="chunked" or response.chunked is not True or response.length is not None:raise ValueError()
            return None
        if response.chunked is not False:raise ValueError()
        if length:
            if not re.fullmatch(r"[0-9]{1,20}",length[0]):raise ValueError()
            n=int(length[0])
            if not 1<=n<=max_bytes or type(response.length) is not int or response.length!=n:raise ValueError()
            return n
        # Parser-recognized HTTP close-delimited responses are
        # accepted only where the actual parser recognizes a closing stream.
        if response.will_close is not True or response.length is not None:raise ValueError()
        return None
    except Exception:
        raise ValueError("provider framing") from None

def verified_body(raw,declared,max_bytes):
    if not isinstance(raw,(bytes,bytearray)) or type(max_bytes) is not int or not 1<=len(raw)<=max_bytes:
        raise ValueError("provider framing")
    if declared is not None and (type(declared) is not int or len(raw)!=declared):
        raise ValueError("provider framing")
    return bytes(raw)
