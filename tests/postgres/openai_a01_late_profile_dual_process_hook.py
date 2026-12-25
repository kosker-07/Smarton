"""Exact disposable A02 late-current profile positive A01 nonroot broker -> independent reviewer.

Root's proven positive broker fixture receives the actual synthetic TLS
response through a protected root-only FD6 packet; the independent reviewer
hook gets only the scoped authority, reviewed public evidence, raw bytes and
sanitized permit fields. No runtime or SQL source substitution.
"""
from hashlib import sha256
from pathlib import Path
import os
import w07_service_harness as pg

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A01_REVIEWER_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert os.getenv('SMARTON_A01_DUAL_PROCESS_DISPOSABLE_ONLY')=='yes' and os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def install():
    safety()
    fixture=Path(__file__).with_name('openai_managed_a01_positive_late_profile_case.py')
    raw=fixture.read_bytes();assert sha256(raw).hexdigest()=='5b5be8eec8529d447dbc56935d0d209fb2fdeab133c734c3248dcf9d6d693066'
    text=raw.decode()
    start="            check('managed_response_actual_independent_confirmation',confirmation(independent),(True,))"
    end="            check('managed_response_one_receipt_not_settled',budget(),b)"
    assert text.count(start)==1 and text.count(end)==1
    i=text.index(start);j=text.index(end,i)
    inject="""            # Exact protected FD6 handoff already observed/committed by the
            # separately authenticated nonroot broker. Root only passes the
            # raw received bytes and independently scoped/sanitized permit
            # fields; reviewer hook reconstructs the request/policy itself.
            from openai_a01_receipt_reviewer_process_hook import exercise as isolated_receipt
            from openai_broker_positive_late_process_case import BROKER,WORKER
            from openai_a01_receipt_reviewer_process_hook import REVIEWER_UID
            check('dual_process_distinct_role_uids',len({BROKER,WORKER,REVIEWER_UID}),3)
            check('dual_process_exact_protected_handoff_fields',set(packet),{'kind','raw','permit','request_sha256','response_sha256','normalized_sha256'})
            check('dual_process_packet_no_raw_provider_key',b'sk-synthetic-never-sent-a01' not in received,True)
            isolated=isolated_receipt(admin,a,req,policy,permit,received,independent,check)
            check('dual_process_independent_response_sha',isolated.evidence.response_sha256,packet['response_sha256'])
            check('dual_process_independent_normalized_sha',isolated.normalized_sha256,packet['normalized_sha256'])
            check('dual_process_independent_exact_request_payload',(isolated.evidence.request_sha256,isolated.evidence.payload_sha256),(packet['request_sha256'],payload))
"""
    fixture.write_text(text[:i]+inject+text[j:])
    import openai_managed_a01_positive_late_profile_case as root
    root.install()
    harness=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    htext=harness.read_text()
    assert htext.count('managed_a01_positive_late_profile_pg16=True')==1
    harness.write_text(htext.replace('managed_a01_positive_late_profile_pg16=True','managed_a01_late_profile_dual_pg16=True',1))

if __name__=='__main__':install()
