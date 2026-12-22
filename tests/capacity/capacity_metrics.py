"""Small deterministic helpers for measured workload evidence, not an SLA."""
from collections import Counter
from math import ceil,isfinite
from threading import Lock
from time import perf_counter


def summarize(values):
    ordered=sorted(values)
    if not ordered or any(type(v) not in (float,int) or not isfinite(v) or v<0 for v in ordered):
        raise ValueError("invalid measurement")
    def percentile(fraction):
        return round(ordered[ceil(fraction*len(ordered))-1],3)
    return {"n":len(ordered),"p50_ms":percentile(.5),"p95_ms":percentile(.95),
            "max_ms":round(ordered[-1],3)}


class ConnectionMeter:
    """Track actual returned exclusive connections and release exactly once."""
    def __init__(self):
        self._lock=Lock();self._active=self._peak=0;self._counts=Counter();self._connect_ms=[]
    def connect(self,role,factory):
        begin=perf_counter();raw=factory();duration=(perf_counter()-begin)*1000
        with self._lock:
            self._active+=1;self._peak=max(self._peak,self._active)
            self._counts[role]+=1;self._connect_ms.append(duration)
        return _Tracked(raw,self)
    def released(self):
        with self._lock:
            if self._active<=0:raise AssertionError("connection_counter_underflow")
            self._active-=1
    def evidence(self):
        with self._lock:
            return {"opened":sum(self._counts.values()),"peak_open":self._peak,
                    "open_at_end":self._active,"opened_by_role":dict(sorted(self._counts.items())),
                    "connection_latency":summarize(self._connect_ms)}


class _Tracked:
    def __init__(self,raw,meter):
        self._raw=raw;self._meter=meter;self._released=False
    def __getattr__(self,name):return getattr(self._raw,name)
    def __enter__(self):self._raw.__enter__();return self
    def _release(self):
        if not self._released:
            self._released=True;self._meter.released()
    def close(self):
        try:self._raw.close()
        finally:
            if self._raw.closed:self._release()
    def __exit__(self,*args):
        try:return self._raw.__exit__(*args)
        finally:
            if self._raw.closed:self._release()
