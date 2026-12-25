"""Review-only A02 late-current startup fingerprint; no send/key/dispatch RPC.
Separate from the original positive A01 broker startup. This module does not
accept a caller-supplied pin, does not mutate DB state and is fixture-scoped.
"""
PINS=(
 ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79','v'),
 ('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67','v'),
 ('snapshot_v1.manifest_a02_runtime_pins()','e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49','s'),
 ('snapshot_v1.manifest_launch_prerequisites()','24aebfb20fb25d295de08db00ac5627f620c1f8bb10186379769033c2528b5d7','s'),
 ('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a','v'),
 ('snapshot_v1.broker_metadata_prerequisites()','4e31ad40719c941b49d62b9ef41bd4de283047cc8ae6ce837fc4266856a58df4','s'),
)
def verify_late_current_profile(db):
    """Verify exact restricted canonical review login and no direct private access."""
    try:
        if db.execute("""SELECT current_database(),current_user,session_user,
          coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),
          rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
          NOT EXISTS(SELECT 1 FROM pg_auth_members x WHERE x.member=r.oid OR x.roleid=r.oid),
          NOT has_table_privilege(session_user,'snapshot_v1.manifest_a02_late_source','SELECT,INSERT,UPDATE,DELETE'),
          NOT has_table_privilege(session_user,'snapshot_v1.manifest_a02_late_source_revoked','SELECT,INSERT,UPDATE,DELETE')
          FROM pg_roles r WHERE r.rolname=session_user""").fetchone()!=('smarton_w07_service','role_attempt_runtime','role_attempt_runtime',True,True,True,True,True):
            return False
        for sig,digest,volatility in PINS:
            row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.provolatile::text,NOT p.prosecdef,
              pg_get_userbyid(p.proowner)='snapshot_owner',
              p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
              NOT has_function_privilege(session_user,p.oid,'EXECUTE'),
              NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
              FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
            if row!=(digest,volatility,True,True,True,True,True):return False
        return True
    except Exception:return False
