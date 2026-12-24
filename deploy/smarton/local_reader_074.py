"""Separate owner-local reader inventory, no writer or provider authority."""
LOCAL_DB = 'smarton_owner_local_074'
LOCAL_HOST = 'smarton-owner-local-074-db'
LOCAL_ADMIN = 'smarton_local_074_admin'
READERS = {'gm_readiness_reader':'SMARTON_GM_READINESS',
           'ga4_report_reader':'SMARTON_GA4_EXTENDED',
           'gm_final_status_reader':'SMARTON_GM_FINAL_STATUS',
           'gm_customer_draft_reader':'SMARTON_GM_CUSTOMER_DRAFT',
           'play_country_status_reader':'SMARTON_PLAY_COUNTRY_STATUS',
           'apple_customer_reader':'SMARTON_APPLE_CUSTOMER'}

def customer_reader_passwords(env, *, profile, database, host, admin,
                              existing_passwords, root, load_secret):
    files={r:root/('smarton-local-074-'+r.replace('_','-')+'-password') for r in READERS}
    actual={p.name for p in root.glob('smarton-local-074-*')}
    if (env.get('SMARTON_LOCAL_074_ENABLE')!='1' or
        (profile,database,host,admin)!=('local',LOCAL_DB,LOCAL_HOST,LOCAL_ADMIN) or
        env.get('SMARTON_PROVIDER_MODE')!='local_chatgpt' or
        env.get('SMARTON_DELIVERY_AUTHORIZED')!='0' or
        env.get('SMARTON_GA4_ENABLE','0')!='0' or
        env.get('SMARTON_OIDC_ENABLE')!='1' or
        actual!={p.name for p in files.values()}):
        raise ValueError('local-074 target or inventory')
    if any(env.get(f+'_ENABLE')!='1' or env.get(f+'_READ_AUTHORIZED')!='1' for f in READERS.values()):
        raise ValueError('local-074 explicit read gates')
    if set(existing_passwords)&set(READERS):raise ValueError('local-074 role collision')
    values={r:load_secret(p,{(0,65534,0o440)}) for r,p in files.items()}
    if len(set((*existing_passwords.values(),*values.values())))!=len(existing_passwords)+len(values):
        raise ValueError('local-074 role credential reuse')
    return values
