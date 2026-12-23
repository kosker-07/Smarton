"""Controlled metadata acceptance: mutate copies only, never actual Docker."""
import copy,importlib.util,json,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('target',Path(__file__).resolve().parents[2]/'deploy/smarton/verify-owner-local-target-079.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
data=json.loads(Path(sys.argv[1]).read_text());assert isinstance(data,list) and len(data)==1
d=data[0];args=sys.argv[2:]; m.verify(d,*args)
def deny(label,edit):
    bad=copy.deepcopy(d);edit(bad)
    try:m.verify(bad,*args)
    except (ValueError,KeyError,TypeError,AssertionError):print('metadata denied:',label)
    else:raise AssertionError('wrong metadata accepted: '+label)
deny('wrong exact image',lambda x:x.update(Image='sha256:'+'0'*64))
deny('wrong project',lambda x:x['Config']['Labels'].update({'com.docker.compose.project':'foreign'}))
deny('wrong service',lambda x:x['Config']['Labels'].update({'com.docker.compose.service':'foreign'}))
deny('public port',lambda x:x['HostConfig'].update(PortBindings={'5432/tcp':[{'HostIp':'0.0.0.0','HostPort':'5432'}]}))
deny('foreign network',lambda x:x['NetworkSettings']['Networks'].update({'unrelated':{'NetworkID':'0'*64}}))
deny('foreign volume',lambda x:next(a for a in x['Mounts'] if a['Type']=='volume').update(Name='foreign-data'))
deny('extra bind',lambda x:x['Mounts'].append({'Type':'bind','Destination':'/unexpected','Source':'/tmp','RW':False}))
deny('wrong DB identity',lambda x:x['Config'].update(Env=[y.replace('POSTGRES_DB=smarton_owner_local_074','POSTGRES_DB=wrong') for y in x['Config']['Env']]))
deny('privileged',lambda x:x['HostConfig'].update(Privileged=True))
print('OWNER_LOCAL_079_TOPOLOGY_OK: actual controlled metadata + nine negative copies; no owner login')
