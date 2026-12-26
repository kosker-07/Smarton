"""Dormant same-live phase-one currentness reader; no phase-two authority.

The original phase-one metadata is only a comparison reference, never proof
of retirement or an independent instruction. This module cannot yet be run:
the independently measured retirement/old-public-key evidence adapter is
missing, as are current approved source and actual funding/hold evidence.

Each observation uses the already reviewed fixed bounded READ ONLY queries.
Two matching observations do not lock rows, serialize concurrent changes or
grant permission to sign, admit, claim, activate a role or call a provider.
The eventual admission transaction requires separate review. No DML, lock,
new request, credential, issuance, consumption or provider entrypoint.
"""
from dataclasses import dataclass
import os,time
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_business_scratch import verify_runtime_live
from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
from tests.deploy.current115_product_test_live_owner_current_continuation import need,hexn
from tests.deploy.current115_product_test_phase1_handoff import _observe
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,job_key

@dataclass(frozen=True,slots=True,repr=False)
class CurrentReadMetadata:
    phase1:PhaseOne
    execution_authorized:bool=False

def operational_gate():
    # Never use comparison metadata as independently observed retirement,
    # key custody, source authorization, budget hold or replay evidence.
    need(False)

def exact_historical(phase1,*,binding,now):
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne)
    need(type(now) is int and type(phase1.deadline_us) is int and now*1000000<phase1.deadline_us)
    need(phase1.execution_authorized is False and phase1.binding_sha==binding.digest and hexn(phase1.commitment,64))
    need(phase1.a01_job==job_key(binding.record()["request_key"],"A01"))
    return phase1

def same_current(*,original,first,second,binding,now):
    """Pure comparison only. No caller-provided authority flags or digests."""
    original=exact_historical(original,binding=binding,now=now)
    need(exact_historical(first,binding=binding,now=now)==original)
    need(exact_historical(second,binding=binding,now=now)==original)
    return CurrentReadMetadata(second)

def repeat_current_phase1(*,s,binding,scratch,runtime,historical):
    """Future private, exact runtime-only fixture observer; always HOLD now.

    Existing _observe checks owned exact container/image/network/volume,
    catalogue, actual fixed canonical projection and zero broker/dispatch/
    usage metadata. It checks the original PhaseOne commitment and deadline
    when supplied; here a historical reference is mandatory, never None.
    Old issuer path absence and network isolation are necessary but not
    sufficient: real independent phase-one retirement must still be observed.
    """
    operational_gate()
    expected=exact_historical(historical,binding=binding,now=int(time.time()))
    need(runtime==s.prefix+"-runtime")
    need(not os.path.lexists(CUSTODY) and verify_runtime_live(scratch,s.token) is True)
    first=_observe(s,binding,scratch,runtime,expected)
    # Establish a separate live read rather than reusing a transaction
    # snapshot. No claim of concurrency serialization or absence locking.
    need(not os.path.lexists(CUSTODY) and verify_runtime_live(scratch,s.token) is True)
    second=_observe(s,binding,scratch,runtime,expected)
    need(not os.path.lexists(CUSTODY) and verify_runtime_live(scratch,s.token) is True)
    return same_current(original=expected,first=first,second=second,binding=binding,now=int(time.time()))
