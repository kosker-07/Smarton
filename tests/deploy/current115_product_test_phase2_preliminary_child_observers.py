"""Strict40-specific independent observer entry contracts, hard HOLD.

No import or call to an enabled strict37 fresh-evidence gate. Actual fixed
public history/source, reader and native locator leaf pins require separate
review before this profile can observe anything. No fake observations.
"""
from tests.deploy.current115_product_test_owner_current_signer import need
def gate():
    need(False)

def _origin(stages,work_fd):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=stages,work_fd=work_fd)

def observe_preliminary_old_public(work_fd):
    _origin((0,),work_fd);need(False)

def observe_preliminary_start_current(work_fd,history):
    _origin((1,),work_fd);need(False)

def observe_preliminary_old_native_live(work_fd,history):
    _origin((1,),work_fd);need(False)

def verify_preliminary_child_retired_current(work_fd,pre):
    _origin((2,),work_fd);need(False)

def verify_preliminary_child_current_again(work_fd,retired):
    _origin((2,3,4),work_fd);need(False)

def observe_preliminary_independent_issuer(work_fd,retired):
    _origin((3,4),work_fd);need(False)

def observe_preliminary_stopped_reviewer(work_fd,retired):
    _origin((4,),work_fd);need(False)
