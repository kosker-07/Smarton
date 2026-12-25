"""Explicit alternate A02 per-job-stage-launch positive A01 review startup. No fallback to old pin.
No production endpoint or activation. Uses previously reviewed broker protocol.
"""
import os,socket,sys
from base64 import b64decode
from hashlib import sha256
from internal.runtime.provider_openai_broker_positive_review import (
 CanonicalAdmissionReview,need,PURPOSE,CANONICAL_DSN,WIRE_FILE,BUNDLE_FILE,CONSUME,_PINS,_PIN_SQL,
 _load_binding,_peer,_parse,_root_descriptor,plan,load_databases,reconstruct,OpenAILoopbackReviewWire,redacted_correlation,_payload
)
from internal.runtime.managed_openai_a02_late_current_preflight import PINS AS LATE_CURRENT_PINS

LATE_METADATA_PIN='1d5de51cd18c041e916fdb09141a59100292488d9d07d6a13e05537492ddea7f'
LATE_PINS=tuple((sig,LATE_METADATA_PIN if sig=='snapshot_v1.broker_metadata_prerequisites()' else digest,definer,volatility,grant) for sig,digest,definer,volatility,grant in _PINS)

def verify_stage_profile(db):
    # Old late-profile verifier is intentionally incompatible; retain all
    # exact unchanged pins and explicitly select only this stage-launch profile.
    pairs=tuple((sig,LATE_METADATA_PIN if sig=='snapshot_v1.broker_metadata_prerequisites()' else digest,vol) for sig,digest,vol in LATE_CURRENT_PINS)
    for sig,digest,vol in pairs:
        if db.execute(_PIN_SQL,(False,sig)).fetchone()!=(digest,False,vol,'snapshot_owner',True,False,True):return False
    for sig,digest,definer,vol in (
      ('snapshot_v1.stage_launch_prereqs()','f24dd045996f86c93e052c75918542b309d937c8074620464029eb17e1d8289c',False,'s'),
      ('snapshot_v1.manifest_launch_observe_presend()','5cd841c1d961fdc9b0484a070f20d7bd39c95d6cda86b5da4ccf2b8e6fbb50a6',True,'v')):
        if db.execute(_PIN_SQL,(False,sig)).fetchone()!=(digest,definer,vol,'snapshot_owner',True,False,True):return False
    return db.execute("SELECT NOT has_table_privilege(session_user,'snapshot_v1.manifest_stage_launch_approval','SELECT,INSERT,UPDATE,DELETE'),NOT has_table_privilege(session_user,'snapshot_v1.manifest_a02_late_source','SELECT,INSERT,UPDATE,DELETE')").fetchone()==(True,True)

class LateCurrentPositiveBroker(CanonicalAdmissionReview):
    def _canonical_preflight(self,db):
        super()._canonical_preflight(db)
        need(verify_stage_profile(db))
    def _metadata_pins(self,db):
        for sig,digest,definer,volatility,grant in LATE_PINS:
            # Isolated review only: consume remains private to the canonical
            # login in this fixture. Metadata principal must NEVER acquire it.
            if sig==CONSUME:
                row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
                    p.prosecdef,p.provolatile::text,pg_get_userbyid(p.proowner),
                    cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                    NOT has_function_privilege(session_user,p.oid,'EXECUTE'),
                    NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)),
                    has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
                    FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
                need(row==(digest,definer,volatility,'snapshot_owner',True,True,True,True))
            else:need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(digest,definer,volatility,'snapshot_owner',True,grant,True))


def startup(binding_fd,peer,plan_fd):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')=='disposable_openai_positive_stage_profile_review')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    import time,psycopg
    b=_load_binding(binding_fd,time.time);need(b is not None)
    current=lambda:_peer(peer,b,'broker',time.time);need(current())
    database,plan_sha=plan(_root_descriptor(plan_fd),b)
    a,c,raw,bundle=load_databases(database,b.broker_uid);need(current())
    policy,req=reconstruct(bundle,b,time.time)
    v=_parse(raw,384000);need(set(v)=={'port','certificate_b64','certificate_sha','payload_b64','correlation'})
    body=b64decode(v['payload_b64'],validate=True);cert=b64decode(v['certificate_b64'],validate=True)
    need(body==_payload(req) and sha256(body).hexdigest()==b.payload_sha256 and v['correlation']==redacted_correlation(b.request_sha256))
    wire=OpenAILoopbackReviewWire(v['port'],cert,v['certificate_sha'],v['correlation'])
    return LateCurrentPositiveBroker(lambda:psycopg.connect(**a,autocommit=False),lambda:psycopg.connect(**c,autocommit=False),database,b,plan_sha,current,wire,body,policy,req).run_once()

def main():
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as peer:
            outcome=startup(3,peer,5)
            if outcome=='observed-response':print('OpenAI provider broker: HOLD (positive response privately observed)',flush=True);return 78
    except Exception:pass
    print('OpenAI provider broker: HOLD (canonical admission unavailable)',flush=True);return 78
if __name__=='__main__':sys.exit(main())
