"""Pure owner presentation boundary; never a provider request."""
import re,time
_KEYS={'state','asOf','source','receiptSha','analyticsVerified','readOnly'}
def status(read_committed,*,clock=time.time):
    unavailable={'state':'NOT_VERIFIED','analyticsVerified':False,'readOnly':True}
    try:
        if not callable(read_committed):return unavailable
        evidence=read_committed();now=int(clock())
        if (type(evidence) is not dict or set(evidence)!=_KEYS or evidence['state']!='PROJECT_METADATA_VERIFIED' or evidence['source']!='Firebase Management API' or type(evidence['asOf']) is not int or not 0<=now-evidence['asOf']<=900 or type(evidence['receiptSha']) is not str or not re.fullmatch(r'[a-f0-9]{64}',evidence['receiptSha']) or evidence['analyticsVerified'] is not False or evidence['readOnly'] is not True):return unavailable
        return dict(evidence)
    except Exception:return unavailable
