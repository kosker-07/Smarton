"""Fixture-only restore measurement helpers; no production I/O."""
from hashlib import sha256
import json
import re

def fixture_ports(source,target,host,user,password):
    if (host!="127.0.0.1" or user!="smarton_ci" or password!="smarton_disposable_test_only"
            or any(type(p) is not str or not re.fullmatch(r"[0-9]{1,5}",p) for p in (source,target))):
        raise ValueError("non_fixture_configuration")
    a,b=int(source),int(target)
    if a==b or not 1<=a<=65535 or not 1<=b<=65535:raise ValueError("non_fixture_configuration")
    return a,b

def summary(rows):
    """Aggregate equality evidence, not raw rows or per-record identifiers."""
    if not rows or any(type(n) is not str or type(c) is not int or c<0 or
        type(h) is not str or not re.fullmatch(r"[a-f0-9]{64}",h) for n,c,h in rows):
        raise ValueError("snapshot_summary")
    if len({n for n,_,_ in rows})!=len(rows):raise ValueError("snapshot_summary")
    return {"tables":len(rows),"rows":sum(c for _,c,_ in rows),
        "aggregate_sha256":sha256(json.dumps(sorted(rows),separators=(",",":")).encode()).hexdigest()}
