"""Disposable CI only: exact review-root test hook; no product file changes."""
import os,sys
from pathlib import Path
from hashlib import sha256
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_POPULATED_RESTORE_ONLY')=='yes'
mode=sys.argv[1]
pins={"COMBINED":"216e624c4e38479bbc47299b9b436996cb6517a79ced3494bd2623e31c59314c","DISPLAY":"db5276d67101feb5e14b4cf8a5dd1c33f2038082bbd1163b4db338ab6deb1a9a"}
assert mode in pins
path=Path(__file__).resolve().with_name('combined_adoption_harness.py' if mode=='COMBINED' else 'gm_customer_draft_067.py')
raw=path.read_bytes();assert sha256(raw).hexdigest()==pins[mode], 'fixture root changed; re-review'
text=raw.decode()
if mode=='COMBINED':
    mark="    scope_checks('reapplied')"
    assert text.count(mark)==1
    text=text.replace(mark,mark+"\n    from populated_restore_rehearsal import combined as restore_combined\n    restore_combined(factory,admin,expect)")
else:
    mark="        display.renew();display.approve();signed_in_customer_flow.run(shared,draft=draft_body,display=display)"
    assert text.count(mark)==1
    text=text.replace(mark,"        display.renew();display.approve()\n        from populated_restore_rehearsal import display as restore_display\n        restore_display(shared,key,digest,draft_body,fd,od)\n        display.renew();signed_in_customer_flow.run(shared,draft=draft_body,display=display)")
path.write_text(text)
