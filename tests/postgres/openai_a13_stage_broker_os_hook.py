"""Disposable actual separate A13 nonroot metadata broker/worker only."""
from hashlib import sha256
from pathlib import Path
from openai_managed_a13_stage_broker_case import safety
def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a13_stage_broker_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='c5f150f11bfd50c838ed5ccb3152d57f3a32bec3c75d1d7fe88e511a113c062f'
    data=raw.decode()
    marker="    try:\n        check('a13_stage_broker_default_ungranted_consume_denied'"
    helper="    def process(expected,label):\n        from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256\n        expires=min(int(time.time())+30,a.lease_until-1);assert expires>time.time()+5\n        data={'fixture':'disposable-pg16-openai-a13-stage-broker-review','host':pg.HOST,'port':int(pg.PORT),'database':pg.DB,\n          'password':pg.ROLES[role],'canonical_password':pg.ROLES[canonical],'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),\n          'tenant':t,'subject':s,'job':j,'worker_actor':key.worker_actor,'generation':key.lease_generation,'launch_sha':launch,'epoch':ep,\n          'request_sha':req.request_sha256,'payload_sha':p['provider']['payload_sha256'],'shape_sha':exact_request_shape_sha256(req),\n          'plan_sha':plan,'source_sha':source,'expires':expires}\n        result=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).with_name('openai_a13_stage_broker_process_case.py'))],input=json.dumps(data),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=40)\n        assert pg.ROLES[role] not in result.stdout+result.stderr and pg.ROLES[canonical] not in result.stdout+result.stderr\n        try:value=json.loads(result.stdout)\n        except json.JSONDecodeError:value={'invalid_process_output':True}\n        if not expected:value.pop('redacted_diagnostic',None)\n        check('a13_stage_broker_actual_OS_peer_'+label,(result.returncode,value),(0,{'canonical_metadata_consumed':expected,'broker_exit':78,'private_dsns_denied':True,'ip_denied':True,'no_ipc_payload':True}))\n"
    start="        check('a13_stage_broker_actual_independent_request',request(challenge=test_digest),True)"
    ending="        with admin() as c:\n            check('a13_stage_broker_one_exact_metadata_consume_no_dispatch'"
    replacement="        # The positive metadata path is now performed by a real distinct clean-exec pair.\n        process(True,'consumed')\n        process(False,'restart')\n        with admin() as c:test_digest=c.execute(\"SELECT challenge_sha FROM snapshot_v1.manifest_a13_stage_broker_request WHERE job_id=%s\",(j,)).fetchone()[0]\n"
    assert data.count(marker)==1 and data.count(start)==1 and data.count(ending)==1
    data=data.replace(marker,helper+"    try:\n        process(False,'ungranted')\n        check('a13_stage_broker_default_ungranted_consume_denied'",1)
    ix=data.index(start);end=data.index(ending,ix)
    path.write_text(data[:ix]+replacement+data[end:])
    from openai_managed_a13_stage_broker_case import install as prior
    prior()
if __name__=='__main__':install()
