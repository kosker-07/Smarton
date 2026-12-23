"""Exact Railway closed app, original customer runtime and fixed cert options.
No arbitrary DSN fields, public authentication or provider invocation.
"""
import os,re,stat
from pathlib import Path
import psycopg
from psycopg.conninfo import conninfo_to_dict
from cryptography import x509
from .railway_closed_db import ClosedRailwayBoundary,validate_closed_env
from .launch import _ROLES,load_configuration,UnconfiguredIdentityRuntime
from .customer import _ASSETS,ConnectionFactories,CustomerRuntime
ROLE_DIR=Path('/run/secrets/roles');CA='/run/secrets/smarton-db-ca.pem'

def params_for(config,role):
    base=dict(config.connections[role]);crt=ROLE_DIR/(role+'.crt');key=ROLE_DIR/(role+'.key')
    for p in (crt,key):
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o777!=0o400 or st.st_nlink!=1:raise ValueError('private certificate file')
    c=x509.load_pem_x509_certificate(crt.read_bytes())
    if c.subject.rfc4514_string()!='CN='+role:raise ValueError('client role cert')
    if base['host']!='smarton-db.railway.internal' or base['sslrootcert']!=CA or base['port']!='5432':raise ValueError('fixed private database')
    return base|{'sslcert':str(crt),'sslkey':str(key)},c.serial_number

def create_application():
    try:
        env=dict(os.environ)
        if env.pop('SMARTON_RAILWAY_MTLS_ENABLE',None)!='1':raise ValueError('mTLS gate')
        validate_closed_env(env,_ROLES)
        config=load_configuration(env,conninfo_to_dict)
        if config.database!='smarton' or config.identity_enabled:raise ValueError('closed app scope')
        connections={}
        for role in _ROLES:
            p,serial=params_for(config,role)
            with psycopg.connect(**p,autocommit=True) as db:
                result=db.execute('''SELECT current_database(),current_user,session_user,
                  (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),
                  (SELECT client_dn FROM pg_stat_ssl WHERE pid=pg_backend_pid()),
                  (SELECT client_serial FROM pg_stat_ssl WHERE pid=pg_backend_pid()),
                  NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                  NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                  FROM pg_roles r WHERE rolname=current_user''').fetchone()
                if (result is None or len(result)!=8 or result[:4]!=(config.database,role,role,True) or result[4] not in ('CN='+role,'/CN='+role) or result[5:]!=(serial,True,True)):raise ValueError('mTLS role proof')
            connections[role]=p
        def factory(role):
            def connect():return psycopg.connect(**connections[role],autocommit=False,application_name='smarton-customer-'+role)
            return connect
        runtime=UnconfiguredIdentityRuntime(CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in _ROLES}),expected_database=config.database,allowed_origin=config.origin,identity_provider_ready=None))
        return ClosedRailwayBoundary(runtime,origin=config.origin,assets=_ASSETS)
    except Exception:raise RuntimeError('SMARTon Railway mTLS runtime rejected') from None
