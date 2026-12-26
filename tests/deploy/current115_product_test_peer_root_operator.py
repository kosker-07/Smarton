"""Source-only fixed native product-test START peer root-FD operator variant.

No change to historical operator, no DNS rewrite, no arbitrary route.
Both TLS hostname and actual approved private START peer/DB IP are pinned
in private generated test copy; actual root/UID/FD/role checks retained.
"""
from ipaddress import IPv4Address,IPv4Network
from tests.deploy.current115_product_test_owner_current_bridge import compile_product_test_operator_sources,swap,PRODUCT_DB_HOST,need
# Only fixed child outcomes and categories; no credential/subject/ID/SQL.
CHILD_STAGES=frozenset(("entry","environment","ambient","os_identity","plan_fd","plan_shape","plan_expiry","uid_match","material_fds","material_integrity","certificate","dsn","dsn_peer","perform_expiry","start_ready","start_call","round_ready","round_call","connect","tls_identity","outcome"))
CHILD_EXPIRY=frozenset(("expired","under5","5to15","over15","unknown"))
DURATION_CLASS=frozenset(("under1","1to5","5to15","over15"))
OPERATOR_OUTCOMES=frozenset(("HOLD","REFUSED","STARTED","ALREADY"))
def observed_expiry(expires_at,now):
    if type(expires_at) is not int:return "unknown"
    n=expires_at-now
    return "expired" if n<=0 else "under5" if n<5 else "5to15" if n<=15 else "over15"
def validate_child_result(value):
    return type(value) is dict and set(value)=={"outcome","actual_root_fd_process","child_stage","child_expiry","copy_class","child_class"} and value["actual_root_fd_process"] is True and all(type(value[k]) is str for k in ("outcome","child_stage","child_expiry","copy_class","child_class")) and value["outcome"] in OPERATOR_OUTCOMES and value["child_stage"] in CHILD_STAGES and value["child_expiry"] in CHILD_EXPIRY and value["copy_class"] in DURATION_CLASS and value["child_class"] in DURATION_CLASS
def validate_operator_observation(value):
    if type(value) is not dict or set(value)!={"mode","variant","before_expiry","after_expiry","outcome","actual_root_fd_process","child_stage","child_expiry","copy_class","child_class"}:return False
    if not all(type(value[k]) is str for k in ("mode","variant","before_expiry","after_expiry")) or value["mode"] not in ("start","round") or value["variant"] not in ("normal","wrong_uid") or value["before_expiry"] not in CHILD_EXPIRY or value["after_expiry"] not in CHILD_EXPIRY:return False
    return validate_child_result({k:v for k,v in value.items() if k not in ("mode","variant","before_expiry","after_expiry")})
def _child_diagnostic_sources(process,fixture):
    # Only generated private variant. Original process/fixed SQL/FDs unchanged.
    process=swap(process,"def need(ok):",'''_stage="entry"
_deadline=None
def _mark(stage):
    global _stage
    _stage=stage
def _expiry():
    if type(_deadline) is not int:return "unknown"
    n=_deadline-time.time()
    return "expired" if n<=0 else "under5" if n<5 else "5to15" if n<=15 else "over15"
def need(ok):''')
    process=swap(process,"    x=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False))","    global _deadline\n    _mark('plan_shape');x=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False))")
    process=swap(process,"    need(type(x['expires_at']) is int and clock()<x['expires_at']<=clock()+300)","    _mark('plan_expiry');need(type(x['expires_at']) is int and clock()<x['expires_at']<=clock()+300);_deadline=x['expires_at']")
    process=swap(process,"    need(clock()<p['expires_at'])","    _mark('perform_expiry');need(clock()<p['expires_at'])")
    process=swap(process,"        need(start.ready() and clock()<p['expires_at'])","        _mark('start_ready');need(start.ready() and clock()<p['expires_at'])")
    process=swap(process,"        outcome=start.start(p['request_key'],p['minutes'])","        _mark('start_call');outcome=start.start(p['request_key'],p['minutes'])")
    process=swap(process,"        need(dispatch.ready() and clock()<p['expires_at'])","        _mark('round_ready');need(dispatch.ready() and clock()<p['expires_at'])")
    process=swap(process,"        outcome,_=dispatch.round()","        _mark('round_call');outcome,_=dispatch.round()")
    process=swap(process,"    need(outcome in OUTCOMES)","    _mark('outcome');need(outcome in OUTCOMES)")
    process=swap(process,"    need(sys.argv[1:]==[] and os.environ.get(GATE)=='approved_once')","    _mark('environment');need(sys.argv[1:]==[] and os.environ.get(GATE)=='approved_once')")
    process=swap(process,"    need(not any(k.startswith(('PG','OPENAI'","    _mark('ambient');need(not any(k.startswith(('PG','OPENAI'")
    process=swap(process,"    need(os.getuid()==os.geteuid()!=0","    _mark('os_identity');need(os.getuid()==os.geteuid()!=0")
    process=swap(process,"    pr,pi=read_fd(3,8192,{0o400});p=plan(pr);need((os.geteuid(),os.getegid())==(p['uid'],p['gid']))","    _mark('plan_fd');pr,pi=read_fd(3,8192,{0o400});p=plan(pr);_mark('uid_match');need((os.geteuid(),os.getegid())==(p['uid'],p['gid']))")
    process=swap(process,"    dr,di=read_fd(4,4096,{0o400});","    _mark('material_fds');dr,di=read_fd(4,4096,{0o400});")
    process=swap(process,"    need(len({pi,di,ci,xi,ki})==5","    _mark('material_integrity');need(len({pi,di,ci,xi,ki})==5")
    process=swap(process,"    c=x509.load_pem_x509_certificate(cert);","    _mark('certificate');c=x509.load_pem_x509_certificate(cert);")
    process=swap(process,"    d=conninfo_to_dict(dr.decode('utf-8'))","    _mark('dsn');d=conninfo_to_dict(dr.decode('utf-8'))")
    process=swap(process,"    need(d['hostaddr']==START_PEER)","    _mark('dsn_peer');need(d['hostaddr']==START_PEER)")
    process=swap(process,"        need(time.time()<p['expires_at']);db=psycopg.connect(**d,autocommit=True)","        enclosing=_stage;_mark('connect');need(time.time()<p['expires_at']);db=psycopg.connect(**d,autocommit=True)")
    process=swap(process,"            db.autocommit=False;return db","            db.autocommit=False;_mark(enclosing);return db")
    process=swap(process,"            actual=db.execute(","            _mark('tls_identity');actual=db.execute(")
    process=swap(process,"    print('customer strategy operator: '+outcome,flush=True)","    print('customer strategy operator: '+outcome+'|'+_stage+'|'+_expiry(),flush=True)")
    fixture=swap(fixture,"import fcntl,json,os,shutil,sys,tempfile","import fcntl,json,os,shutil,sys,tempfile,re,time")
    fixture=swap(fixture,"    outcome=result.decode().strip().removeprefix('customer strategy operator: ')\n    assert code==(78 if outcome in ('HOLD','UNCLEAR','UNKNOWN') else 0)\n    return outcome",'''    m=re.fullmatch(rb"customer strategy operator: ([A-Z_]{1,16})\\|([a-z_]{1,32})\\|([a-z0-9]{1,10})\\n",result)
    assert m is not None
    outcome,stage,expiry=(x.decode("ascii") for x in m.groups())
    assert stage in '''+repr(tuple(sorted(CHILD_STAGES)))+''' and expiry in '''+repr(tuple(sorted(CHILD_EXPIRY)))+'''
    assert code==(78 if outcome in ('HOLD','UNCLEAR','UNKNOWN') else 0)
    return outcome,stage,expiry''')
    fixture=swap(fixture,"\ndef main():\n",'''
def elapsed_class(start):
    elapsed=time.monotonic()-start
    return "under1" if elapsed<1 else "1to5" if elapsed<5 else "5to15" if elapsed<=15 else "over15"
def main():
''')
    fixture=swap(fixture,"        root=Path(td);root.chmod(0o755);app=root/'app';app.mkdir();","        copy_started=time.monotonic();root=Path(td);root.chmod(0o755);app=root/'app';app.mkdir();")
    fixture=swap(fixture,"        outcome=launch(app,runtime/'bin/python',root,p,o['password'],o['ca'].encode(),o['cert'].encode(),o['key'].encode(),o['variant'])\n    print(json.dumps({'outcome':outcome,'actual_root_fd_process':True}))",'''        copy_class=elapsed_class(copy_started);child_started=time.monotonic()
        outcome,stage,expiry=launch(app,runtime/'bin/python',root,p,o['password'],o['ca'].encode(),o['cert'].encode(),o['key'].encode(),o['variant'])
        child_class=elapsed_class(child_started)
    print(json.dumps({'outcome':outcome,'actual_root_fd_process':True,'child_stage':stage,'child_expiry':expiry,'copy_class':copy_class,'child_class':child_class}))''')
    return process,fixture
def compile_peer_operator(*,start_peer_ip,db_ip,private_cidr,issuer_dn):
    net=IPv4Network(private_cidr,strict=True);peer=IPv4Address(start_peer_ip);db=IPv4Address(db_ip)
    need(str(peer)==start_peer_ip and str(db)==db_ip and peer!=db and peer in net and db in net)
    need(net.prefixlen>=16 and net.prefixlen<=30 and any(net.subnet_of(IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    need(peer not in (net.network_address,net.broadcast_address) and db not in (net.network_address,net.broadcast_address))
    need(type(issuer_dn) is str and 1<=len(issuer_dn)<=160 and issuer_dn.startswith(("CN=","/CN=")) and all(c.isascii() and (c.isalnum() or c in "=/._- ") for c in issuer_dn))
    old,fixture=compile_product_test_operator_sources()
    process=swap(old,"DB='smarton'","DB='smarton'\nSTART_PEER="+repr(start_peer_ip)+"\nSERVER_IP="+repr(db_ip)+"\nCLIENT_ISSUER="+repr(issuer_dn))
    process=swap(process,"{'host','port','dbname','user','password','sslmode','sslrootcert','sslcert','sslkey','connect_timeout'}","{'host','hostaddr','port','dbname','user','password','sslmode','sslrootcert','sslcert','sslkey','connect_timeout'}")
    process=swap(process,"    def factory():","    need(d['hostaddr']==START_PEER)\n    def factory():")
    process=swap(process,"s.client_dn,s.client_serial FROM pg_stat_ssl","s.client_dn,s.client_serial,s.issuer_dn,host(inet_client_addr()),host(inet_server_addr()) FROM pg_stat_ssl")
    process=swap(process,"'CN='+role,c.serial_number),(DB,role,role,True,'/CN='+role,c.serial_number)","'CN='+role,c.serial_number,CLIENT_ISSUER,START_PEER,SERVER_IP),(DB,role,role,True,'/CN='+role,c.serial_number,CLIENT_ISSUER,START_PEER,SERVER_IP)")
    fixture=swap(fixture,"host="+PRODUCT_DB_HOST+" port=5432","host="+PRODUCT_DB_HOST+" hostaddr="+start_peer_ip+" port=5432")
    process,fixture=_child_diagnostic_sources(process,fixture)
    fixture=swap(fixture,"private_process.write_text("+repr(old)+",encoding='utf-8')","private_process.write_text("+repr(process)+",encoding='utf-8')")
    return process,fixture
