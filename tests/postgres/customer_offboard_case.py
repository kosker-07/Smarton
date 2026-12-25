"""Real isolated PG16 approved membership offboarding; signed synthetic identities only."""
import os,sys,time,json,secrets
from pathlib import Path
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'tests/postgres'))
import psycopg
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from deploy.smarton.roles import CANONICAL
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.session import PostgresSessionAuthority
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.session import _digest
from internal.db.migration_authority import migrate
import w07_service_harness as pg
CHECKS=[]
def check(name,value):
    if not value or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)
def main():
    if os.environ.get('SMARTON_OFFBOARD_DISPOSABLE_ONLY')!='1' or os.environ.get('GITHUB_ACTIONS')!='true':raise ValueError('fixture only')
    pg.ROLES.update({r:'fixture_'+secrets.token_urlsafe(36) for r in (*CANONICAL,'customer_offboard_approver','customer_offboard_runtime','customer_offboard_auditor')})
    pg.ensure_roles_and_database()
    def factory(role):return lambda:pg.connect(role,pg.ROLES[role])
    def owner_sql(file):
        with closing(pg.connect('snapshot_owner',pg.ROLES['snapshot_owner'],autocommit=True)) as db:db.execute((ROOT/'internal/db'/file).read_text(),prepare=False)
    with factory('snapshot_owner')() as db:
        check('canonical_018',migrate(db,expected_database=pg.DB)['applied'][-1]=='018_tenant_onboarding')
    pg.seed()
    a,p,b=secrets.token_bytes(32),secrets.token_bytes(32),secrets.token_bytes(32)
    with factory('tenant_onboarding_issuer')() as db:
        db.execute("INSERT INTO snapshot_v1.tenant_onboarding_approval(approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at) VALUES(%s,%s,%s,'Lale','Kullanici',clock_timestamp()+interval '2 minutes')",(a,p,b))
    with factory('tenant_onboarding_runtime')() as db:
        check('independently_approved_canonical_enrollment',db.execute("SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,'Lale','Kullanici')",(a,p,b)).fetchone()==(True,))
    owner_sql('customer_offboard_v1.proposal.sql')
    owner_sql('customer_offboard_v1_down.proposal.sql');check('empty_down_allowed',True)
    owner_sql('customer_offboard_v1.proposal.sql')
    session=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    browsers=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048);nonces=set()
    def redeem(n):
        if n not in nonces:return False
        nonces.remove(n);return True
    verifier=OIDCIdentityVerifier(issuer='https://fixture-idp.invalid',audience='fixture-app',keys={'fixture':key.public_key()},bindings={'target':SubjectBinding('Lale','Kullanici'),'same':SubjectBinding('Lale','Okur'),'other':SubjectBinding('Çam','Okur'),'third':SubjectBinding('Ege','Okur')},mfa_acr={'fixture-mfa'},redeem_nonce=redeem)
    def identity(label):
        now=int(time.time());n=secrets.token_urlsafe(32);nonces.add(n)
        claims={'iss':'https://fixture-idp.invalid','aud':'fixture-app','sub':label,'nonce':n,'acr':'fixture-mfa','amr':['pwd','mfa'],'exp':now+120,'iat':now,'auth_time':now}
        v=verifier.verify(jwt.encode(claims,key,algorithm='RS256',headers={'kid':'fixture'}),expected_nonce=n)
        assert v is not None and v.mfa
        return v
    target=session.issue(identity('target'));same=session.issue(identity('same'));other=session.issue(identity('other'));third=session.issue(identity('third'))
    check('initial_signed_target_active',target and session.verify(target) is not None)
    check('initial_same_tenant_other_member_active',same and session.verify(same) is not None)
    check('initial_other_active',other and session.verify(other) is not None)
    check('initial_third_active',third and session.verify(third) is not None)
    binding=browsers.bootstrap();pointer=browsers.begin(binding,0);pointer=browsers.commit(binding,pointer.generation,_digest(target))
    check('actual_browser_pointer',browsers.read(binding).session_digest==_digest(target))
    def approve(d,t='Lale',s='Kullanici',interval='2 minutes'):
        with factory('customer_offboard_approver')() as db:db.execute('INSERT INTO snapshot_v1.customer_offboard_approval(approval_digest,tenant_id,subject,expires_at) VALUES(%s,%s,%s,clock_timestamp()+%s::interval)',(d,t,s,interval))
    def offboard(d,t='Lale',s='Kullanici',before=None):
        with factory('customer_offboard_runtime')() as db:
            if before:db.execute("SELECT set_config('smarton.tenant',%s,true)",(before,))
            v=db.execute('SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)',(d,t,s)).fetchone()[0]
            return v
    d=secrets.token_bytes(32)
    check('unapproved_digest_denied',offboard(d) is False)
    approve(d)
    check('wrong_tenant_denied',offboard(d,'Çam') is False)
    check('wrong_subject_denied',offboard(d,s='Other') is False)
    check('spoofed_scope_denied',offboard(d,before='Lale') is False)
    check('wrong_request_preserves_active',session.verify(target) is not None)
    expired=secrets.token_bytes(32);approve(expired,t='Ege',s='Okur',interval='0.5 seconds');time.sleep(0.6)
    check('expired_approval_denied',offboard(expired,t='Ege',s='Okur') is False)
    check('expired_target_unchanged',session.verify(third) is not None)
    def denied(role,sql,args=()):
        try:
            with factory(role)() as db:db.execute(sql,args)
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    check('approver_no_execute',denied('customer_offboard_approver','SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)',(d,'Lale','Okur')))
    check('runner_no_direct_update',denied('customer_offboard_runtime',"UPDATE snapshot_v1.membership SET active=false WHERE tenant_id='Lale'"))
    check('runner_no_direct_approval',denied('customer_offboard_runtime','SELECT * FROM snapshot_v1.customer_offboard_approval'))
    check('runner_no_enroll',denied('customer_offboard_runtime','SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,%s,%s)',(d,d,d,'Lale','Okur')))
    check('reader_no_offboard',denied('snapshot_reader','SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)',(d,'Lale','Okur')))
    check('auditor_no_offboard',denied('customer_offboard_auditor','SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)',(d,'Lale','Okur')))
    # Real competing sessions against the same one-shot approval, commit serialization.
    with ThreadPoolExecutor(max_workers=2) as ex:out=list(ex.map(lambda _:offboard(d),range(2)))
    check('one_commit_only',sorted(out)==[False,True])
    check('old_session_denied',session.verify(target) is None)
    check('old_browser_pointer_resolves_denied',session.verify_digest(browsers.read(binding).session_digest) is None)
    check('new_verified_sign_in_denied',session.issue(identity('target')) is None)
    check('same_tenant_other_member_preserved',session.verify(same) is not None)
    check('other_tenant_session_preserved',session.verify(other) is not None)
    check('unrelated_customer_new_login_preserved',session.issue(identity('other')) is not None)
    check('expired_unrelated_session_preserved',session.verify(third) is not None)
    check('replay_denied',offboard(d) is False)
    with factory('customer_offboard_auditor')() as db:
        row=db.execute('SELECT tenant_id,subject,committed_at FROM snapshot_v1.customer_offboard_audit WHERE approval_digest=%s',(d,)).fetchall()
        consumed=db.execute('SELECT consumed_at FROM snapshot_v1.customer_offboard_approval WHERE approval_digest=%s',(d,)).fetchone()[0]
        check('exact_atomic_audit',len(row)==1 and row[0]==('Lale','Kullanici',consumed))
    try:owner_sql('customer_offboard_v1_down.proposal.sql')
    except psycopg.Error:check('populated_down_refused',True)
    else:raise AssertionError('down history erased')
    # The original onboarding approval cannot be reused; inactive membership remains.
    with factory('tenant_onboarding_runtime')() as db:
        check('no_onboarding_replay_after_offboard',db.execute("SELECT snapshot_v1.onboard_approved_customer(%s,%s,%s,'Lale','Kullanici')",(a,p,b)).fetchone()==(False,))
    check('post_failed_down_still_denied',session.verify(target) is None)
    check('post_failed_down_other_unchanged',session.verify(other) is not None)
    print(json.dumps({'actual_pg16':True,'signed_synthetic_identity':True,'already_active_session_offboarded':True,'real_customer':False,'production':False,'external_calls':0,'passed':len(CHECKS),'failed':0,'checks':CHECKS}))
if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('offboard fixture failed class='+type(exc).__name__+' checked='+str(len(CHECKS))+' sqlstate='+str(getattr(exc,'sqlstate',None))+' label='+(str(exc) if isinstance(exc,AssertionError) else ''),file=sys.stderr);raise SystemExit(1)
