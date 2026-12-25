"""Add a distinct synthetic second identity to the existing disposable fixture."""
import copy,json,os,secrets,sys,uuid
from pathlib import Path
root=Path(sys.argv[1])
assert os.environ.get('SMARTON_CUSTOMER_IDP_CI_DISPOSABLE')=='yes'
assert root==Path(os.environ['RUNNER_TEMP'])/'smarton-customer-idp-fixture'
realm_path=root/'fixture-realm.json';facts_path=root/'fixture-only.json'
realm=json.loads(realm_path.read_bytes());facts=json.loads(facts_path.read_bytes())
assert len(realm['users'])==1 and realm['users'][0]['id']==facts['subject']
new=copy.deepcopy(realm['users'][0]);sub=str(uuid.uuid4());password=secrets.token_urlsafe(30)+'-Az1!';otp=secrets.token_hex(20)
new.update(id=sub,username='fixture-other',email='other@example.invalid')
new['credentials'][0]['value']=password
new['credentials'][1]['secretData']=json.dumps({'value':otp})
realm['users'].append(new)
facts['other']={'subject':sub,'password':password,'otp':otp}
realm_path.write_text(json.dumps(realm));facts_path.write_text(json.dumps(facts))
