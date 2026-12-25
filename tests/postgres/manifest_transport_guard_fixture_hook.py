"""Narrow, removable disposable-CI hook. Do not alter any stage proposal/test source in review tree."""
import os,sys
from hashlib import sha256
from pathlib import Path
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_TRANSPORT_GUARD_DISPOSABLE_ONLY')=='yes'
stage=sys.argv[1]
pins={"A01":"9b2ed1b22aa6e948f7082bec74b7de5243d24d1b67cfa8382248a03b08f0757b","A13":"2413bae172393c52d8193c1a20f423a00b9eab0366f97ed94adedfb272fde117"}
assert stage in pins
path=Path(__file__).resolve().with_name('customer_strategy_manifest_'+stage.lower()+'_case.py')
raw=path.read_bytes()
assert sha256(raw).hexdigest()==pins[stage], 'stage fixture source changed; review hook'
text=raw.decode()
mark="    print(json.dumps(" 
assert text.count(mark)==1
args="factory,admin,key,repository,runtime_request,execution['provider']['payload_sha256']" if stage=='A01' else "factory,admin,key,repo,actual,execution['provider']['payload_sha256']"
call="    from manifest_transport_guard_case import run as transport_guard_case\n    transport_guard_case("+repr(stage)+","+args+")\n"
path.write_text(text.replace(mark,call+mark))
