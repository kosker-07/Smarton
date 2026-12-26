"""Exact package-only PhaseOne shape and pure comparison helpers; no host/DB/authority code."""
from dataclasses import dataclass

def need(ok):
    if ok is not True:raise ValueError("fresh product-test current continuation HOLD")
def digest(v):return sha256(v).hexdigest()
def hexn(value,n):
    return type(value) is str and len(value)==n and all(x in "0123456789abcdef" for x in value)
@dataclass(frozen=True,slots=True,repr=False)
class PhaseOne:
    commitment:str
    binding_sha:str
    a01_job:str
    deadline_us:int
    execution_authorized:bool=False

