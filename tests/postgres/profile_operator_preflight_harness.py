"""Strict disposable hosted config proof. No container or real secret use."""
import json,os,stat,subprocess,sys,runpy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
ROOT=Path(__file__).resolve().parents[2]
DEPLOY=ROOT/'deploy'/'smarton'
sys.path.insert(0,str(DEPLOY))
from preflight import validate,IDENTITY,PROFILE_READER,PROFILE_WRITERS
from roles import CANONICAL,OWNER,RUNTIME

def main():
    assert os.geteuid()==0,'actual protected ownership fixture requires disposable root'
    checks=[]
    def expect(name,cond):
        if cond is not True:raise AssertionError(name)
        checks.append(name)
    def rejected(name,env):
        try:validate(env)
        except ValueError:checks.append(name)
        else:raise AssertionError(name)
    with TemporaryDirectory(prefix='smarton-profile-config-',dir='/tmp') as tmp:
        root=Path(tmp)
        for name in ('db-admin-password','db-server-key','db-server-cert','smarton-db-ca.pem','web-cert','web-key'):(root/name).write_bytes(b'F'*64)
        admin=root/'db-admin-password';os.chown(admin,65534,65534);admin.chmod(0o400)
        for folder,names in (('bootstrap',(OWNER,*CANONICAL)),('migrate',(OWNER,)),('customer',RUNTIME),('identity',IDENTITY)):
            (root/folder).mkdir()
            for name in names:(root/folder/name).write_bytes(b'F'*64)
        (root/'identity'/IDENTITY[0]).write_text(json.dumps({k:'fixture' for k in ('issuer','authorization_endpoint','token_endpoint','jwks_endpoint','client_id','provider_ref','keys','bindings','mfa_acr')}))
        (root/'identity'/IDENTITY[-2]).write_bytes(b'A'*32);(root/'identity'/IDENTITY[-1]).write_bytes(b'B'*32)
        env={'SMARTON_SECRET_DIR':str(root),'SMARTON_PROXY_IMAGE':'nginx@sha256:'+'a'*64,'SMARTON_OIDC_ENABLE':'0'}
        active=dict(env,SMARTON_OIDC_ENABLE='1',SMARTON_PROFILE_ENABLE='1')
        operator=dict(env,SMARTON_PROFILE_OPERATOR_ENABLE='1')
        expect('default_018_unchanged',validate(env))
        rejected('profile_without_identity',dict(env,SMARTON_PROFILE_ENABLE='1'))
        rejected('profile_reader_missing',active)
        rejected('operator_profile_files_missing',operator)
        rejected('profile_operator_combined_denied',dict(active,SMARTON_PROFILE_OPERATOR_ENABLE='1'))
        rejected('invalid_profile_flag',dict(env,SMARTON_PROFILE_ENABLE='yes'))
        rejected('invalid_operator_flag',dict(env,SMARTON_PROFILE_OPERATOR_ENABLE='yes'))
        prepare=runpy.run_path(str(DEPLOY/'profile-prepare.py'))['prepare']
        prepare(root)
        customer=root/'profile'/'customer';operators=root/'profile'/'operator'
        files=[customer/PROFILE_READER,*(operators/n for n in PROFILE_WRITERS)]
        digests=[sha256(f.read_bytes()).digest() for f in files]
        expect('prepared_distinct_random_secrets',len(set(digests))==3 and all(f.stat().st_size==64 for f in files))
        try:prepare(root)
        except FileExistsError:checks.append('prepare_no_overwrite')
        else:raise AssertionError('prepare allowed overwrite')
        expect('prepare_preserved_prior_secrets',[sha256(f.read_bytes()).digest() for f in files]==digests)
        expect('actual_protected_active_reader',validate(active))
        expect('actual_protected_operator',validate(operator))
        expect('prepared_but_disabled_018_still_valid',validate(env))
        path=customer/PROFILE_READER;path.chmod(0o644);rejected('actual_reader_bad_mode',active);path.chmod(0o440)
        os.chown(path,65534,65534);rejected('actual_reader_wrong_owner',active);os.chown(path,0,65534)
        customer.chmod(0o750);rejected('actual_reader_bad_directory_mode',active);customer.chmod(0o550)
        (customer/'accidental-writer').write_bytes(b'X'*64);rejected('actual_extra_customer_file',active);(customer/'accidental-writer').unlink()
        temp=root/'fake-target';path.rename(temp);path.symlink_to(temp);rejected('actual_reader_symlink',active);path.unlink();temp.rename(path)
        op=operators/PROFILE_WRITERS[0];op.chmod(0o644);rejected('actual_operator_bad_mode',operator);op.chmod(0o440)
        admin.chmod(0o644);rejected('actual_admin_bad_mode',operator);admin.chmod(0o400)
        def compose(fixture,*overlays):
            cmd=['docker','compose','-f','compose.yaml']
            for overlay in overlays:cmd+=['-f',overlay]
            if overlays and overlays[-1]=='compose.profile-operator.yaml':cmd+=['--profile','profile-operator']
            cmd+=['config','--format','json']
            p=subprocess.run(cmd,cwd=DEPLOY,env={'PATH':os.environ['PATH'],'HOME':os.environ.get('HOME','/root'),**fixture},capture_output=True,text=True,timeout=30)
            if p.returncode:raise AssertionError('compose_config_failed')
            return json.loads(p.stdout)['services']
        def mounted(service):return {x['source'] if type(x) is dict else x for x in service.get('secrets',[])}
        baseline=compose(env);live=compose(active,'compose.profile.yaml');ops=compose(operator,'compose.profile-operator.yaml')
        baseline_mounts=mounted(baseline['customer'])
        expect('base_customer_no_profile_credential',PROFILE_READER not in baseline_mounts and 'profile-migrate' not in baseline)
        expect('active_exact_reader_only',mounted(live['customer'])==baseline_mounts|{PROFILE_READER})
        expect('active_no_operator_service','profile-migrate' not in live)
        expect('active_owner_verify_only',live['migrate']['environment']['SMARTON_PROFILE_ENABLE']=='1' and mounted(live['migrate'])=={'smarton-db-ca.pem'})
        expect('operator_does_not_change_customer_mounts',mounted(ops['customer'])==baseline_mounts)
        service=ops['profile-migrate'];expect('operator_exact_separate_mounts',mounted(service)=={'smarton-db-ca.pem','db-admin-password',PROFILE_READER,*PROFILE_WRITERS})
        expect('operator_internal_network_only',set(service['networks'])=={'database'} and not service.get('ports') and not service.get('volumes'))
        expect('operator_one_shot',service['command']==['profile_migrate'] and service['restart']=='no' and service['read_only'] is True and service['environment']['SMARTON_PROFILE_OPERATOR_ENABLE']=='1' and service['environment']['SMARTON_PROFILE_ENABLE']=='0')
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_file_metadata':True,'actual_compose_config':True,'deploy':False}))
if __name__=='__main__':main()
