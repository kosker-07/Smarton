"""Builds internal/db/gm_deepseek_union_v1.proposal.sql from its reviewed sources.

044 (GM) and deepseek_strategy_v1 replace the same three functions, so applying
one after the other silently removes the gates of the first. This writes one
transaction with both sets of gates. Every change to a source function is an
exact replacement below that must match exactly once; --check compares the file.
"""
import json,re,sys
from hashlib import sha256
from pathlib import Path
DB=Path(__file__).resolve().parents[1]/'internal/db'
OUT=DB/'gm_deepseek_union_v1.proposal.sql'
def read(name):return (DB/name).read_text()
def body(name):
    text=read(name);start=text.index('\nBEGIN;\n')+8;end=text.rindex('\nCOMMIT;')+1
    return text[start:end]
def function(text,name):
    starts=[m.start() for m in re.finditer(r'(?m)^CREATE (?:OR REPLACE )?FUNCTION snapshot_v1\.'+name+r'\(',text)]
    if len(starts)!=1:raise SystemExit('function '+name+' found '+str(len(starts)))
    end=text.index('$fn$;\n',starts[0])+6
    if text.count('$fn$',starts[0],end)!=2:raise SystemExit('function body '+name)
    return text[starts[0]:end]
def change(text,*pairs):
    for old,new in pairs:
        if text.count(old)!=1:raise SystemExit('expected once, got '+str(text.count(old))+': '+old[:90])
        text=text.replace(old,new)
    return text
def replaced(sql):return re.sub(r'\ACREATE (?:OR REPLACE )?FUNCTION','CREATE OR REPLACE FUNCTION',sql)

strategy=body('deepseek_strategy_v1.proposal.sql');context=body('deepseek_full_context_v1.proposal.sql')
shared=read('044_gm_shared_union.integration.sql');exact=read('044_gm_exact_worker.proposal.sql');hold=read('039_gm_atomic_hold.proposal.sql')
colliding=('attempt_current_row','consume_production_dispatch','reverify_production_dispatch')
ds_current=function(strategy,'attempt_current_row')
for name in (*colliding,'consume_deepseek_dispatch_base','reverify_deepseek_dispatch_base'):strategy=change(strategy,(function(strategy,name),''))
ds_consume=function(context,'consume_deepseek_dispatch_base');context=change(context,(ds_consume,''))
context=change(context,('-- Same body as deepseek_strategy_v1; only the explicit provider value is added.\n',''))
ds_reverify=function(body('deepseek_strategy_v1.proposal.sql'),'reverify_deepseek_dispatch_base')
# Revokes for the two base functions sit in the strategy file before they exist here.
revokes=[line for line in strategy.splitlines() if line.startswith('REVOKE') and '_deepseek_dispatch_base(' in line]
if len(revokes)!=2:raise SystemExit('base revokes')
for line in revokes:strategy=change(strategy,(line+'\n',''))

vault_branch=ds_current[ds_current.index("   IF NOT r.fixture_only AND r.model='deepseek-flash' THEN"):ds_current.index('   ELSIF NOT r.fixture_only THEN')]
vault_branch=change(vault_branch,("   IF NOT r.fixture_only AND r.model='deepseek-flash' THEN\n","   IF NOT r.fixture_only AND r.model='deepseek-flash' THEN\n      IF r.role<>'GM' THEN RETURN; END IF;\n"))
current=change(function(shared,'attempt_current_row'),
    ('   v snapshot_v1.customer_api_vault%ROWTYPE;\n','   v snapshot_v1.customer_api_vault%ROWTYPE;\n   dv snapshot_v1.deepseek_vault%ROWTYPE;\n   da snapshot_v1.deepseek_approval%ROWTYPE;\n   dc snapshot_v1.deepseek_execution_configuration%ROWTYPE;\n'),
    ('   IF NOT r.fixture_only THEN\n      SELECT * INTO v FROM snapshot_v1.customer_api_vault',vault_branch+'   ELSIF NOT r.fixture_only THEN\n      SELECT * INTO v FROM snapshot_v1.customer_api_vault'),
    ('   IF NOT r.fixture_only AND p.expires_at<=clock_timestamp() THEN RETURN; END IF;',"   IF NOT r.fixture_only AND (p.expires_at<=clock_timestamp() OR (r.model='deepseek-flash' AND (da.expires_at<=clock_timestamp() OR dc.expires_at<=clock_timestamp()))) THEN RETURN; END IF;"))
refuse=("g.fixture_only OR g.model IS DISTINCT FROM model_value","g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value")
openai=[change(function(shared,n),refuse) for n in colliding[1:]]
source="""IF g.role<>'GM' THEN RETURN; END IF;
 source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
 IF source_deadline IS NULL THEN RETURN; END IF;
"""
gate="IF NOT FOUND OR g.fixture_only OR g.model<>'deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;\n"
deepseek=[change(sql,(' q snapshot_v1.queue_grant%ROWTYPE;\n',' q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;\n'),(gate,gate+' '+source),
    ('floor(extract(epoch FROM q.expires_at))::bigint)','floor(extract(epoch FROM q.expires_at))::bigint,source_deadline)')) for sql in (ds_consume,ds_reverify)]

# Hold: the approved model picks the vault. There is no second try with the other one.
reserve=change(function(hold,'reserve_gm_operating'),
    ("v snapshot_v1.customer_api_vault%ROWTYPE;","v_active boolean; v_ref text; v_cap bigint;"),
    (" SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;\n"," IF a.model='deepseek-flash' THEN\n  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t FOR SHARE;\n ELSE\n  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t FOR SHARE;\n END IF;\n"),
    ('NOT v.active OR v.key_ref IS DISTINCT FROM a.credential_ref OR v.monthly_cap_minor IS NULL OR allocated IS DISTINCT FROM v.monthly_cap_minor','v_active IS DISTINCT FROM true OR v_ref IS DISTINCT FROM a.credential_ref OR v_cap IS NULL OR allocated IS DISTINCT FROM v_cap'),
    ('b.cap>v.monthly_cap_minor OR a.amount>v.monthly_cap_minor','b.cap>v_cap OR a.amount>v_cap'))
def two_vaults(sql):return change(sql,
    ('   SELECT 1 FROM snapshot_v1.customer_api_vault v\n',"""   SELECT 1 FROM (SELECT tenant_id,active,monthly_cap_minor,key_ref,'openai'::text AS provider FROM snapshot_v1.customer_api_vault
     UNION ALL SELECT tenant_id,active,monthly_cap_minor,key_ref,'deepseek'::text FROM snapshot_v1.deepseek_vault) v
"""),
    ('p.credential_ref=v.key_ref\n','p.credential_ref=v.key_ref AND p.provider=v.provider\n'),
    ('    AND p.subject=sub AND p.job_id=jk',"""    AND (p.provider='openai' OR EXISTS(SELECT 1 FROM snapshot_v1.deepseek_approval da
       JOIN snapshot_v1.deepseek_execution_configuration dc ON dc.tenant_id=da.tenant_id AND dc.configuration_sha256=p.configuration_sha256
       JOIN snapshot_v1.deepseek_vault dv ON dv.tenant_id=da.tenant_id AND dv.generation=da.credential_generation
       WHERE (da.tenant_id,da.subject,da.job_id,da.lease_generation)=(p.tenant_id,p.subject,p.job_id,p.lease_generation)
        AND da.active AND da.expires_at>clock_timestamp() AND dc.active AND dc.expires_at>clock_timestamp()))
    AND p.subject=sub AND p.job_id=jk"""))
either_ref=("ref_value !~ '^ref-[A-Za-z0-9_-]{1,90}$'","ref_value !~ '^(ref-[A-Za-z0-9_-]{1,90}|deepseek-ref-[a-f0-9]{32})$'")
ready=two_vaults(function(exact,'customer_vault_gm_ready'));claim=change(function(exact,'claim_preapproved_gm'),either_ref)

# The source proofs name no provider themselves. The approved hold does; before it
# exists (planning, nothing spent) any one active vault with the exact cap is enough.
gate_old=(" SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;\n"
    " IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS DISTINCT FROM b.customer_cap_minor THEN RETURN; END IF;\n")
def proof(sql,unapproved):
    return change(sql,('v snapshot_v1.customer_api_vault%ROWTYPE;','chosen text;'),(gate_old,""" SELECT x.model INTO chosen FROM snapshot_v1.gm_hold_approval x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.generation=expected_generation;
"""+unapproved+""" IF NOT snapshot_v1.gm_vault_current(t,chosen,b.customer_cap_minor) THEN RETURN; END IF;
"""))
planning=proof(function(hold,'gm_scoped_input_proof'),'')
working=proof(function(exact,'gm_worker_input_proof'),' IF NOT FOUND THEN RETURN; END IF;\n')
hardened=read('029_gm_evidence_hardening.proposal.sql')
inputs=proof(function(hardened,'resolve_gm_inputs'),' IF NOT FOUND THEN RETURN; END IF;\n')
page=change(function(hardened,'read_gm_evidence_readiness'),(' v snapshot_v1.customer_api_vault%ROWTYPE;',''),
    ('''        SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=ss.tenant_id FOR SHARE;
        IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS NULL THEN value:='MISSING';
        ELSIF v.monthly_cap_minor<>b.customer_cap_minor THEN value:='EXPIRED';
''','''        IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=ss.tenant_id AND v.active AND v.monthly_cap_minor IS NOT NULL)
         AND NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=ss.tenant_id AND v.active AND v.monthly_cap_minor IS NOT NULL) THEN value:='MISSING';
        ELSIF NOT snapshot_v1.gm_vault_current(ss.tenant_id,NULL,b.customer_cap_minor) THEN value:='EXPIRED';
'''))
vault_current="""CREATE POLICY gm_input_approval_read ON snapshot_v1.gm_hold_approval FOR SELECT TO snapshot_owner
 USING(session_user='gm_input_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''));
CREATE FUNCTION snapshot_v1.gm_vault_current(t text,chosen text,cap bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF chosen IS DISTINCT FROM 'deepseek-flash' THEN
  PERFORM 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.active AND v.monthly_cap_minor=cap FOR SHARE;
  IF FOUND OR chosen IS NOT NULL THEN RETURN FOUND; END IF;
 END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t AND v.active AND v.monthly_cap_minor=cap FOR SHARE;
 RETURN FOUND;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_vault_current(text,text,bigint) FROM PUBLIC;
"""

# What each replaced function must look like now: exact body, owner, definer rights
# as in its source, and no PUBLIC execute. Anything else was not reviewed: refuse.
vault=read('017_customer_api_vault_up.sql')
prior=[(n,function(shared,n)) for n in colliding]+[('reserve_gm_operating',function(hold,'reserve_gm_operating')),('customer_vault_gm_ready',function(exact,'customer_vault_gm_ready')),
    ('claim_preapproved_gm',function(exact,'claim_preapproved_gm')),
    ('resolve_gm_inputs',function(hardened,'resolve_gm_inputs')),('read_gm_evidence_readiness',function(hardened,'read_gm_evidence_readiness')),
    ('gm_scoped_input_proof',function(hold,'gm_scoped_input_proof')),('gm_worker_input_proof',function(exact,'gm_worker_input_proof')),('vault_admin_write',function(vault,'vault_admin_write')),('resolve_customer_key_cipher',function(vault,'resolve_customer_key_cipher'))]
def pin(name,sql):
    head,code,_=sql.split('$fn$')
    return "('"+name+"','"+sha256(code.encode()).hexdigest()+"',"+str('SECURITY DEFINER' in head).lower()+')'
pins=',\n  '.join(pin(*p) for p in prior)

def assemble(catalog_check):
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only: no canonical ledger entry, no activation, no provider call.
-- Apply after 044, 048 and before any DeepSeek dispatch. Do NOT apply
-- deepseek_strategy_v1 or deepseek_full_context_v1 to a GM schema: they are in here.
-- A DeepSeek GM job needs only the DeepSeek vault. With this file alone its
-- A01/A02/A13/A14 sources must be accepted work made with OpenAI; a customer who
-- never had an OpenAI key also needs role_deepseek_v1.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
SET LOCAL search_path=pg_catalog;
DO $check$
 DECLARE changed text;
 BEGIN
 IF to_regclass('snapshot_v1.gm_hold_binding') IS NULL OR to_regprocedure('snapshot_v1.gm_bound_sources_current(text,text,text,text,bigint,text,bigint,text,text,text)') IS NULL
  OR to_regclass('snapshot_v1.deepseek_vault') IS NOT NULL THEN RAISE EXCEPTION 'GM schema without DeepSeek required'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES
  """+pins+""") AS w(name,body,definer) WHERE (SELECT count(*) FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname=w.name)<>1
   OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname=w.name
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=w.body AND p.prosecdef=w.definer AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)))
  THEN RAISE EXCEPTION 'GM schema differs from the reviewed one'; END IF;
"""+catalog_check+""" END;
$check$;
"""+strategy+'\n'+context+"""
ALTER TABLE snapshot_v1.gm_hold_approval DROP CONSTRAINT gm_hold_approval_model_check;
ALTER TABLE snapshot_v1.gm_hold_approval DROP CONSTRAINT gm_hold_approval_credential_ref_check;
ALTER TABLE snapshot_v1.gm_hold_approval ADD CONSTRAINT exact_provider_model_ref CHECK(
 (model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture' AND credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')
 OR (model='deepseek-flash' AND credential_ref ~ '^deepseek-ref-[a-f0-9]{32}$'));
-- Both sets of gates: every role source and hold gate of 044, and the vault,
-- configuration, price and approval gates of the model the grant names.
"""+replaced(current)+''.join(map(replaced,openai))+''.join(map(replaced,deepseek))+'\n'.join(revokes)+'\n'+replaced(reserve)+replaced(ready)+replaced(claim)+vault_current+replaced(planning)+replaced(working)+replaced(inputs)+replaced(page)+'RESET ROLE;\nCOMMIT;\n'

def names():
    """Everything of the existing schema that the new statements name."""
    text=assemble('');text=text[text.index('$check$;'):]
    name=r'((?:snapshot|profile)_v1\.[a-z0-9_]+)\b'
    old=lambda found:{n for n in found if 'deepseek' not in n and n!='snapshot_v1.gm_vault_current'}
    tables=old(re.findall(r'\b(?:INTO|UPDATE|ON|TABLE|REFERENCES) '+name,text)+re.findall(r'\b(?:FROM|JOIN) '+name+r'(?!\()',text))
    new=set(re.findall(r'CREATE FUNCTION '+name,text))
    return sorted(old(re.findall(name+r'\(',text))-tables-new),sorted(n.split('.')[1] for n in tables)
def catalog_query():
    functions,tables=names()
    return read('gm_deepseek_union_prior.sql').replace('@functions@',','.join("'"+n+"'" for n in functions)).replace('@tables@',','.join("'"+n+"'" for n in tables))
def build():
    # Recorded in CI from a schema built only from the reviewed files.
    known=json.loads(read('gm_deepseek_union_prior.json'))
    return assemble(""" SELECT string_agg(coalesce(a.object,w.object),', ' ORDER BY coalesce(a.object,w.object)) INTO changed FROM (
"""+catalog_query()+""") a FULL JOIN (VALUES
  """+',\n  '.join("('"+k+"','"+v+"')" for k,v in sorted(known.items()) or [('none','')])+""") AS w(object,digest) ON w.object=a.object WHERE a.digest IS DISTINCT FROM w.digest;
 IF changed IS NOT NULL THEN RAISE EXCEPTION 'GM schema differs from the reviewed one' USING DETAIL=left(changed,900); END IF;
""")

FINAL=DB/'gm_deepseek_final_review_v1.proposal.sql'
def build_final():
    """The last review, the customer status and the approved draft share one source
    proof (its newest text is in 067). It asked only for the OpenAI vault."""
    old=function(read('067_gm_customer_draft.proposal.sql'),'gm_final_source_rows')
    new=change(old,('v snapshot_v1.customer_api_vault%ROWTYPE;',''),(gate_old,' IF NOT snapshot_v1.gm_vault_current(t,ha.model,b.customer_cap_minor) THEN RETURN; END IF;\n'))
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only: no canonical ledger entry, no activation, no provider call.
-- Apply after 051, 054, 059, 067 and gm_deepseek_union_v1. The model of the approved
-- hold picks the vault that must still be active with the same cap; the other
-- provider's vault neither helps nor blocks. Every other gate is unchanged. A02
-- and A14 sources made with DeepSeek also need role_deepseek_final_v1.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog;
DO $check$
 BEGIN
 IF to_regprocedure('snapshot_v1.gm_vault_current(text,text,bigint)') IS NULL OR NOT EXISTS(SELECT 1 FROM pg_proc p
  WHERE p.oid=to_regprocedure('snapshot_v1.gm_final_source_rows(text,text,text,bigint,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='"""+sha256(old.split('$fn$')[1].encode()).hexdigest()+"""'
   AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
  THEN RAISE EXCEPTION 'final review schema differs from the reviewed one'; END IF;
 END;
$check$;
"""+replaced(new)+'RESET ROLE;\nCOMMIT;\n'

ROLES=DB/'role_deepseek_v1.proposal.sql';ROLES_FINAL=DB/'role_deepseek_final_v1.proposal.sql'
JOB=(('a01','A01','035_a01_atomic_hold'),('a02','A02','041_a02_atomic_hold'),('a14','A14','038_a14_exact_source_worker'))
OWNED={}
def owned(rows,message):
    """Refuse unless each named function still has exactly its reviewed body."""
    OWNED[message]=list(rows)
    return """ IF EXISTS(SELECT 1 FROM (VALUES
  """+',\n  '.join(pin(*r) for r in rows)+""") AS w(name,body,definer) WHERE (SELECT count(*) FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname=w.name)<>1
   OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname=w.name
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=w.body AND p.prosecdef=w.definer AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)))
  THEN RAISE EXCEPTION '"""+message+"""'; END IF;
"""
def approved(sql,*places):
    """'openai' in a source gate becomes the provider of the approved hold of that job."""
    if sql.count("'openai'")!=len(places):raise SystemExit('provider gates '+str(sql.count("'openai'")))
    for new in places:sql=re.sub(r"'openai'(::text)?",lambda _:new,sql,count=1)
    return sql
def held(role,job='j',gen='g',planner=None,row=None):
    call="snapshot_v1.role_job_provider('"+role+"',t,s,"+job+","+gen+")"
    # Planning happens before a hold can exist and spends nothing. Everyone else
    # needs the approved hold: no hold, no provider, no source.
    return call if planner is None else "CASE WHEN session_user IN ("+planner+") THEN coalesce("+call+","+row+".provider) ELSE "+call+" END"
def explicit(sql,name):
    """Same approval, but the provider the customer agreed to is said out loud."""
    sql=change(sql,('FUNCTION snapshot_v1.'+name+'(','FUNCTION snapshot_v1.'+name+'_for('),(' boolean) RETURNS boolean' if ' boolean) RETURNS boolean' in sql else ' boolean)\n RETURNS boolean',',PROVIDER_ARG'),("'openai'",'provider_value'))
    sql=sql.replace(',PROVIDER_ARG',' boolean,provider_value text) RETURNS boolean')
    return change(sql,(" BEGIN\n"," BEGIN\n IF provider_value IS NULL OR provider_value NOT IN ('openai','deepseek') THEN RETURN false; END IF;\n"))
def build_roles():
    f=lambda file,name:function(read(file+'.proposal.sql'),name)
    approvals=(('027_a01_public_evidence_intake','a01_approve_public','a01_public_approval'),('031_a01_public_derived_projection','a01_approve_derived','a01_public_derived_consent'),
        ('033_a02_typed_source_intake','a02_approve_source','a02_source_approval'),('034_a14_historical_evidence','a14_approve_history','a14_history_approval'))
    old={};new={}
    def put(name,before,after):old[name]=before;new[name]=after
    s=f('035_a01_atomic_hold','a01_sources_current');put('a01_sources_current',s,approved(s,held('A01',planner="'a01_plan_reader'",row='a')))
    s=f('041_a02_atomic_hold','a02_sources_current');put('a02_sources_current',s,approved(s,held('A02',planner="'a02_plan_reader'",row='a'),held('A02',planner="'a02_plan_reader'",row='c')))
    plan="'a14_plan_approver','a14_plan_reader'"
    s=f('038_a14_exact_source_worker','a14_worker_source_rows');put('a14_worker_source_rows',s,approved(s,held('A14',planner=plan,row='a'),held('A14',planner=plan,row='x')))
    s=f('031_a01_public_derived_projection','a01_read_derived');put('a01_read_derived',s,approved(s,held('A02',job='target')))
    s=f('033_a02_typed_source_intake','a02_read_source');put('a02_read_source',s,approved(s,held('A02')))
    s=f('034_a14_historical_evidence','a14_history_read');put('a14_history_read',s,change(s,("grant_row.model !~ '^gpt-'","a.provider IS DISTINCT FROM "+held('A14')+" OR a.provider IS DISTINCT FROM (CASE WHEN grant_row.model='deepseek-flash' THEN 'deepseek' ELSE 'openai' END)")))
    s=f('048_gm_strict_predecessor_gate','a02_review_sources_current');put('a02_review_sources_current',s,approved(s,held('A02'),held('A02')))
    s=f('048_gm_strict_predecessor_gate','a14_review_source_rows');put('a14_review_source_rows',s,approved(s,held('A14'),held('A14')))
    for low,up,file in JOB:
        s=f(file,'reserve_'+low+'_operating')
        n=change(s,('v snapshot_v1.customer_api_vault%ROWTYPE;','v_active boolean; v_ref text; v_cap bigint;'),(' SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;\n',""" IF a.model='deepseek-flash' THEN
  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t FOR SHARE;
 ELSE
  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t FOR SHARE;
 END IF;
"""),('NOT v.active OR v.key_ref<>a.credential_ref OR','v_active IS DISTINCT FROM true OR v_ref IS DISTINCT FROM a.credential_ref OR'))
        put('reserve_'+low+'_operating',s,n.replace('v.monthly_cap_minor IS NULL','v_cap IS NULL').replace('v.monthly_cap_minor<>allocated','v_cap<>allocated').replace('>v.monthly_cap_minor','>v_cap'))
        worker={'a01':'030_a01_source_fenced_worker','a02':'037_a02_source_fenced_worker','a14':file}[low]
        s=f(worker,'customer_vault_'+low+'_ready');put('customer_vault_'+low+'_ready',s,two_vaults(s))
        s=f(worker,'claim_preapproved_'+low);put('claim_preapproved_'+low,s,change(s,either_ref))
    s=function(read('017_customer_api_vault_up.sql'),'customer_vault_worker_ready');put('customer_vault_worker_ready',s,two_vaults(s))
    s=f('023_a13_preapproved_claim','claim_preapproved_a13');put('claim_preapproved_a13',s,change(s,either_ref))
    union=read(OUT.name)
    s=function(union,'attempt_current_row');put('attempt_current_row',s,change(s,("      IF r.role<>'GM' THEN RETURN; END IF;\n","      IF r.role NOT IN ('A01','A02','A13','A14','GM') THEN RETURN; END IF;\n")))
    whole=function(union,'consume_production_dispatch');start=whole.index(" IF g.role='A01' THEN");end=whole.index(' SELECT * INTO p FROM',start)
    branches=change(whole[start:end],("'RUNNING');\n   IF source_deadline IS NULL THEN RETURN; END IF;\n END IF;\n","'RUNNING');\n   IF source_deadline IS NULL THEN RETURN; END IF;\n ELSIF g.role<>'A13' THEN RETURN;\n END IF;\n"))
    for name in ('consume_deepseek_dispatch_base','reverify_deepseek_dispatch_base'):
        s=function(union,name);put(name,s,change(s,(' '+source,branches)))
    dropped=lambda t,c:'ALTER TABLE snapshot_v1.'+t+' DROP CONSTRAINT '+c+';\n'
    tables=''.join(dropped(t,t+'_provider_check')+'ALTER TABLE snapshot_v1.'+t+" ADD CONSTRAINT known_provider CHECK(provider IN ('openai','deepseek'));\n" for _,_,t in approvals)
    for low,_,_ in JOB:
        h=low+'_hold_approval'
        tables+=dropped(h,h+'_model_check')+dropped(h,h+'_credential_ref_check')+'ALTER TABLE snapshot_v1.'+h+""" ADD CONSTRAINT exact_provider_model_ref CHECK(
 (model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture' AND credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')
 OR (model='deepseek-flash' AND credential_ref ~ '^deepseek-ref-[a-f0-9]{32}$'));
-- Tenant only: a hidden row would look like "no hold"; the callers are owner functions.
CREATE POLICY role_provider_read ON snapshot_v1."""+h+""" FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.tenant',true),''));
"""
    which="((role='GM' AND policy_version='gm-strategy-v2') OR (role IN ('A01','A02','A14') AND policy_version='role-artifact-v2') OR (role='A13' AND policy_version NOT IN ('gm-strategy-v2','role-artifact-v2')))"
    tables+=dropped('role_attempt_grant','exact_fixture_or_production_model')+"""ALTER TABLE snapshot_v1.role_attempt_grant ADD CONSTRAINT exact_fixture_or_production_model
 CHECK((fixture_only AND model='gpt-fixture-only') OR (NOT fixture_only AND
 ((model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture') OR
 (model='deepseek-flash' AND route='gpt-primary' AND """+which+"""))));
"""+dropped('role_attempt_grant','provider_context_limit')+"""ALTER TABLE snapshot_v1.role_attempt_grant ADD CONSTRAINT provider_context_limit CHECK(
 (model<>'deepseek-flash' AND max_input_tokens BETWEEN 1 AND 100000)
 OR (NOT fixture_only AND model='deepseek-flash' AND route='gpt-primary' AND """+which+"""
  AND max_input_tokens BETWEEN 1 AND (CASE WHEN role='A13' THEN 100000 ELSE 1048576 END) AND max_output_tokens<=4096));
"""
    provider="""CREATE FUNCTION snapshot_v1.role_job_provider(role_value text,t text,s text,j text,g bigint) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE chosen text;
 BEGIN
 IF role_value='A01' THEN SELECT h.model INTO chosen FROM snapshot_v1.a01_hold_approval h WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);
 ELSIF role_value='A02' THEN SELECT h.model INTO chosen FROM snapshot_v1.a02_hold_approval h WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);
 ELSIF role_value='A14' THEN SELECT h.model INTO chosen FROM snapshot_v1.a14_hold_approval h WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);
 END IF;
 RETURN CASE WHEN chosen IS NULL THEN NULL WHEN chosen='deepseek-flash' THEN 'deepseek' ELSE 'openai' END;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.role_job_provider(text,text,text,text,bigint) FROM PUBLIC;
"""
    said=''
    for file,name,_ in approvals:
        source_text=read(file+'.proposal.sql');sql=function(source_text,name)
        who=re.findall(r'GRANT EXECUTE ON FUNCTION[^;]*snapshot_v1\.'+name+r'\(([^)]*)\)[^;]* TO ([a-z0-9_,]+);',source_text)
        if len(who)!=1:raise SystemExit('approver of '+name+' '+str(who))
        old[name]=sql;args=who[0][0]+',text'
        said+=explicit(sql,name)+'REVOKE ALL ON FUNCTION snapshot_v1.'+name+'_for('+args+') FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION snapshot_v1.'+name+'_for('+args+') TO '+who[0][1]+';\n'
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only: no canonical ledger entry, no activation, no provider call.
-- Apply after gm_deepseek_union_v1. A01, A02, A13 and A14 may run on the customer's
-- DeepSeek key. The hold and the consent row of A13 come with
-- a13_consent_hold_v1: do not run A13 on customer data before that file. Consent names one provider, the approved hold names one model, and
-- every later gate of that job compares the two. There is no second try with the
-- other provider, and consent given for OpenAI never covers DeepSeek.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog;
DO $check$
 BEGIN
 IF to_regclass('snapshot_v1.deepseek_vault') IS NULL OR to_regprocedure('snapshot_v1.role_job_provider(text,text,text,text,bigint)') IS NOT NULL THEN RAISE EXCEPTION 'GM union without role provider required'; END IF;
"""+owned(list(old.items()),'role schema differs from the reviewed one')+""" END;
$check$;
"""+tables+provider+said+''.join(replaced(new[n]) for n in new)+'RESET ROLE;\nCOMMIT;\n'
def consented(sql,sending):
    """A finished A13 result is used only under the consent it was made with."""
    return change(sql,("AND x.output_sha256=digest;\n IF NOT FOUND THEN RETURN false; END IF;","AND x.output_sha256=digest;\n IF NOT FOUND OR snapshot_v1.a13_result_allowed(t,sub,jk,worker,gen,l.account,l.source_receipt_sha256,"+sending+") IS DISTINCT FROM true THEN RETURN false; END IF;"))
def build_roles_final():
    file='067_gm_customer_draft.proposal.sql';names=('gm_final_a02_review_sources_current','gm_final_a14_review_source_rows')
    old=[(n,function(read(file),n)) for n in names];a13=[(n,function(read(file),n)) for n in ('gm_final_a13_derived_source_lineage_current','gm_final_a14_review_ga4_current')]
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only. Apply after 067, role_deepseek_v1 and a13_consent_hold_v1: the last review
-- reads A02 and A14 sources with the provider of the approved hold of each of those jobs, and
-- a revoked A13 consent closes the review, the final status and the customer draft.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog;
DO $check$
 BEGIN
 IF to_regprocedure('snapshot_v1.role_job_provider(text,text,text,text,bigint)') IS NULL THEN RAISE EXCEPTION 'role provider required'; END IF;
 IF to_regprocedure('snapshot_v1.a13_result_allowed(text,text,text,text,bigint,text,bytea,boolean)') IS NULL THEN RAISE EXCEPTION 'A13 consent required'; END IF;
"""+owned(old+a13,'final review schema differs from the reviewed one')+""" END;
$check$;
"""+''.join(replaced(approved(s,*[held(r)]*2)) for (n,s),r in zip(old,('A02','A14')))+''.join(replaced(consented(s,'false')) for _,s in a13)+'RESET ROLE;\nCOMMIT;\n'

A13=DB/'a13_consent_hold_v1.proposal.sql'
CLOSED="""-- An approved amount that was never held and whose lease is over. Written under the lock of the job;
-- a reservation that arrives later is refused by this row, whatever any clock says then.
CREATE TABLE snapshot_v1.a13_hold_closed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,
 closed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a13_hold_approval(tenant_id,subject,job_id,generation));
ALTER TABLE snapshot_v1.a13_hold_closed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a13_hold_closed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a13_hold_closed FROM PUBLIC;
CREATE POLICY a13_closed_read ON snapshot_v1.a13_hold_closed FOR SELECT TO snapshot_owner USING(TENANT);
CREATE POLICY a13_closed_insert ON snapshot_v1.a13_hold_closed FOR INSERT TO snapshot_owner WITH CHECK(session_user='a13_hold_releaser' AND TENANT);
""".replace("TENANT","tenant_id=nullif(current_setting('smarton.tenant',true),'')")
NONE=""" IF NOT FOUND THEN
  -- Without an approval nothing is known, and before the end of the approved lease a hold may still come.
  IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_closed x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,g)) THEN
   INSERT INTO snapshot_v1.a13_hold_closed(tenant_id,subject,job_id,generation) SELECT h.tenant_id,h.subject,h.job_id,h.generation FROM snapshot_v1.a13_hold_approval h
    WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g) AND h.lease_until<=extract(epoch FROM clock_timestamp());
   IF NOT FOUND THEN RETURN 'missing'; END IF;
  END IF;
  RETURN 'closed';
 END IF;
"""
# Money of a hold that no worker ever used. A receipt of zero and the normal settlement give it
# back, so the rows and states of the budget stay the ones it already knows.
RELEASE=("""-- A hold whose consent was taken back, or whose lease is over, before any worker claimed the job.
CREATE TABLE snapshot_v1.a13_hold_release(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,reservation_id text NOT NULL,
 reason text NOT NULL CHECK(reason IN ('CONSENT_REVOKED','LEASE_OVER')),released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a13_hold_binding(tenant_id,subject,job_id,generation));
ALTER TABLE snapshot_v1.a13_hold_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a13_hold_release FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a13_hold_release FROM PUBLIC;
CREATE POLICY a13_release_read ON snapshot_v1.a13_hold_release FOR SELECT TO snapshot_owner USING(TENANT);
CREATE POLICY a13_release_insert ON snapshot_v1.a13_hold_release FOR INSERT TO snapshot_owner WITH CHECK(session_user='a13_hold_releaser' AND TENANT);
CREATE POLICY a13_release_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user='a13_hold_releaser' AND TENANT);
CREATE POLICY a13_release_job_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user='a13_hold_releaser' AND TENANT);
CREATE POLICY a13_release_job_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(session_user='a13_hold_releaser' AND TENANT) WITH CHECK(false);
CREATE POLICY a13_release_attempt_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(session_user='a13_hold_releaser' AND TENANT);
CREATE FUNCTION snapshot_v1.release_a13_unused(t text,s text,j text,g bigint) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a13_hold_approval%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; why text; held_state text; result record;
 BEGIN
 IF session_user<>'a13_hold_releaser' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN 'stopped'; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 PERFORM set_config('smarton.budget_subject',s,true);
 -- Hold, claim, send and revocation of this job take the same first lock: a claim is before
 -- this (then nothing is given back) or after it (then it finds no held money).
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 SELECT h.* INTO a FROM snapshot_v1.a13_hold_approval h JOIN snapshot_v1.a13_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);
"""+NONE+""" IF EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_release r WHERE (r.tenant_id,r.reservation_id)=(t,a.reservation_id)) THEN RETURN 'replay'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 -- Once claimed, a send cannot be excluded here: that money waits for its own evidence.
 IF NOT FOUND OR q.generation>=g OR q.state='RUNNING' OR EXISTS(SELECT 1 FROM snapshot_v1.role_attempt x WHERE x.tenant_id=t AND (x.reservation_id=a.reservation_id OR (x.subject,x.job_id,x.lease_generation)=(s,j,g))) THEN RETURN CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.outbox o WHERE o.tenant_id=t AND o.request_key=a.reservation_id AND o.state='SETTLED') THEN 'settled' ELSE 'claimed' END; END IF;
 why:=CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation r WHERE (r.tenant_id,r.subject,r.job_id,r.generation)=(t,s,j,g)) THEN 'CONSENT_REVOKED'
  WHEN a.lease_until<=extract(epoch FROM clock_timestamp()) THEN 'LEASE_OVER' END;
 IF why IS NULL THEN RETURN 'stopped'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||a.reservation_id,289547));
 SELECT o.state INTO held_state FROM snapshot_v1.outbox o WHERE o.tenant_id=t AND o.request_key=a.reservation_id;
 IF held_state IS DISTINCT FROM 'HELD' OR EXISTS(SELECT 1 FROM snapshot_v1.budget_receipt r WHERE r.tenant_id=t AND r.request_key=a.reservation_id) THEN RETURN CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.outbox o WHERE o.tenant_id=t AND o.request_key=a.reservation_id AND o.state='SETTLED') THEN 'settled' ELSE 'claimed' END; END IF;
 INSERT INTO snapshot_v1.a13_hold_release(tenant_id,subject,job_id,generation,reservation_id,reason) VALUES(t,s,j,g,a.reservation_id,why);
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'receipt',true,sha256(convert_to(jsonb_build_array('a13-unused-v1',t,s,j,g,a.reservation_id)::text,'UTF8')),0);
 IF result.decision IS DISTINCT FROM 'receipt_recorded' THEN RAISE EXCEPTION 'unused hold receipt refused'; END IF;
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'settle',true,NULL,NULL);
 IF result.decision IS DISTINCT FROM 'settled' THEN RAISE EXCEPTION 'unused hold settlement refused'; END IF;
 RETURN 'released';
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.release_a13_unused(text,text,text,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a13_hold_releaser;
GRANT EXECUTE ON FUNCTION snapshot_v1.release_a13_unused(text,text,text,bigint) TO a13_hold_releaser;
""").replace("TENANT","tenant_id=nullif(current_setting('smarton.tenant',true),'')")
def build_role_release():
    """The same rule for A01, A02, A14 and GM. They have no revocable result consent, so only an ended lease counts:
    no claim accepts an ended lease, and no send starts without a claimed attempt on held money."""
    names=('a01','a02','a14','gm');member="tenant_id=nullif(current_setting('smarton.tenant',true),'')"
    held=' UNION ALL '.join("SELECT '"+n.upper()+"' AS role_name,h.tenant_id,h.subject,h.job_id,h.generation,h.reservation_id,h.period_start,h.amount,h.lease_until FROM snapshot_v1."+n+"_hold_approval h JOIN snapshot_v1."+n+"_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)" for n in names)
    s=change(RELEASE,(NONE," IF NOT FOUND THEN RETURN 'missing'; END IF;\n"),('-- A hold whose consent was taken back, or whose lease is over, before any worker claimed the job.','-- The same for a hold of A01, A02, A14 or GM whose lease is over before any worker claimed the job.'),
        (" reason text NOT NULL CHECK(reason IN ('CONSENT_REVOKED','LEASE_OVER')),"," role_name text NOT NULL CHECK(role_name IN ('A01','A02','A14','GM')),reason text NOT NULL CHECK(reason='LEASE_OVER'),"),
        ('FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a13_hold_binding(tenant_id,subject,job_id,generation)','FOREIGN KEY(tenant_id,reservation_id) REFERENCES snapshot_v1.reservation(tenant_id,request_key)'),
        ('release_a13_unused(t text,','release_a13_unused(role_value text,t text,'),('DECLARE a snapshot_v1.a13_hold_approval%ROWTYPE;','DECLARE a record;'),(' OR t IS NULL OR s IS NULL',' OR role_value IS NULL OR t IS NULL OR s IS NULL'),
        ('take the same first lock','take the same lock'),('-- Hold, claim, send and revocation','-- Claim and send'),
        ('SELECT h.* INTO a FROM snapshot_v1.a13_hold_approval h JOIN snapshot_v1.a13_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)\n WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);','SELECT x.* INTO a FROM ('+held+') x\n WHERE (x.role_name,x.tenant_id,x.subject,x.job_id,x.generation)=(role_value,t,s,j,g);'),
        ("CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation r WHERE (r.tenant_id,r.subject,r.job_id,r.generation)=(t,s,j,g)) THEN 'CONSENT_REVOKED'\n  WHEN","CASE WHEN"),
        ('(tenant_id,subject,job_id,generation,reservation_id,reason) VALUES(t,s,j,g,a.reservation_id,why)','(tenant_id,subject,job_id,generation,reservation_id,role_name,reason) VALUES(t,s,j,g,a.reservation_id,role_value,why)'),
        ("jsonb_build_array('a13-unused-v1',t","jsonb_build_array('role-unused-v1',role_value,t"))
    s=s.replace('release_a13_unused(text,','release_a13_unused(text,text,').replace('release_a13_unused','release_role_unused').replace('a13_hold_release','role_hold_release').replace('a13_release_','role_release_')
    if 'a13' in s:raise SystemExit('role release')
    return s+''.join('CREATE POLICY role_release_hold_read ON snapshot_v1.'+n+'_hold_'+x+" FOR SELECT TO snapshot_owner USING(session_user='role_hold_releaser' AND "+member+');\n' for n in names for x in ('approval','binding'))
def build_a13():
    """Consent, atomic hold and the gates of A13, in the form A01 already has."""
    roles=build_roles();hold=read('035_a01_atomic_hold.proposal.sql');rename=lambda s:s.replace('a01','a13').replace('A01','A13')
    ready=function(roles,'customer_vault_worker_ready');now=function(roles,'attempt_current_row');provider=function(roles,'role_job_provider')
    budget=function(read('043_shared_role_authority_union.proposal.sql'),'budget_apply');promote=function(read('024_a13_ga4_source_lineage.proposal.sql'),'promote_a13_draft')
    covered="snapshot_v1.a13_grant_covered(%s) IS DISTINCT FROM true"
    changed=[change(provider,(" END IF;\n RETURN CASE"," ELSIF role_value='A13' THEN SELECT h.model INTO chosen FROM snapshot_v1.a13_hold_approval h WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g);\n END IF;\n RETURN CASE")),
        change(budget,("'gm_hold_writer','a02_hold_writer')","'gm_hold_writer','a02_hold_writer','a13_hold_writer')"),("      OR (session_user='budget_receipt_issuer' AND op='receipt')\n","      OR (session_user='a13_hold_releaser' AND kind_value='operating' AND currency_value='USD' AND (op='receipt' AND actual_value=0 OR op='settle') AND EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_release x WHERE x.tenant_id=t AND x.reservation_id=k))\n      OR (session_user='role_hold_releaser' AND kind_value='operating' AND currency_value='USD' AND (op='receipt' AND actual_value=0 OR op='settle') AND EXISTS(SELECT 1 FROM snapshot_v1.role_hold_release x WHERE x.tenant_id=t AND x.reservation_id=k))\n      OR (session_user='budget_receipt_issuer' AND op='receipt')\n")),
        change(ready,("AND w.member_role='artifact_producer_A13' AND g.role='A13'\n","AND w.member_role='artifact_producer_A13' AND g.role='A13'\n    AND snapshot_v1.a13_grant_covered(t,sub,jk,worker,g.lease_generation)\n")),
        change(now,("   IF r.role='A14' AND NOT r.fixture_only AND\n","   IF r.role='A13' AND NOT r.fixture_only AND "+covered%'t,sub,jk,worker,gen'+" THEN RETURN; END IF;\n   IF r.role='A14' AND NOT r.fixture_only AND\n")),
        change(promote,(" instant:=clock_timestamp();\n IF ga.as_of>"," -- The receipt that is promoted is the receipt the customer agreed to send, and still agrees to.\n IF "+covered%'t,sub,jk,worker,gen'+" OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation)=(t,sub,jk,gen)\n  AND c.ga4_account=ga.account AND c.ga4_receipt_sha256=ga.receipt_sha256) THEN RETURN false; END IF;\n instant:=clock_timestamp();\n IF ga.as_of>"))]
    # Whoever feeds a next provider job also needs the consent to be in time; a review or the
    # customer's own screen only needs that it was not taken back.
    users=[(n,function(read(f+'.proposal.sql'),n),s) for f,n,s in (('024_a13_ga4_source_lineage','a13_source_lineage_current','false'),('048_gm_strict_predecessor_gate','a13_derived_source_lineage_current','true'),
        ('048_gm_strict_predecessor_gate','a14_review_ga4_current','false'),('038_a14_exact_source_worker','a14_worker_ga4_current','true'),('044_gm_exact_worker','gm_worker_a13_lineage_current','true'))]
    zones=lambda n,b:b if n not in ('a13_derived_source_lineage_current','a14_review_ga4_current') else change(b,('SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone','SELECT 1 FROM snapshot_v1.known_time_zone z WHERE z.name=b.time_zone COLLATE "C" AND (clock_timestamp() AT TIME ZONE z.name) IS NOT NULL'))
    users=[(n,zones(n,b),s) for n,b,s in users]
    changed+=[consented(b,s) for _,b,s in users]
    # A job that receives the result may run on another provider only with its own consent.
    feeds="snapshot_v1.a13_feeds(%s) IS DISTINCT FROM true"
    rows=function(roles,'a14_worker_source_rows');users.append(('a14_worker_source_rows',rows,''))
    changed.append(change(rows,(" IF NOT FOUND OR l.output_sha256 IS DISTINCT FROM p->>'sourceArtifactSHA256' THEN RETURN; END IF;"," IF NOT FOUND OR l.output_sha256 IS DISTINCT FROM p->>'sourceArtifactSHA256' THEN RETURN; END IF;\n IF "+feeds%"t,s,h.source_job,h.source_generation,l.output_sha256,'A14',j,g,(SELECT k.model FROM snapshot_v1.a14_hold_approval k WHERE (k.tenant_id,k.subject,k.job_id,k.generation)=(t,s,j,g)),CASE WHEN session_user IN ('a14_plan_approver','a14_plan_reader') THEN a.provider END"+" THEN RETURN; END IF;")))
    union=read(OUT.name)
    for name,status in (('gm_scoped_input_proof','gm_handoff_status'),('gm_worker_input_proof','gm_worker_handoff_status'),('resolve_gm_inputs','gm_handoff_status')):
        proof_sql=function(union,name);users.append((name,proof_sql,''));gate="  IF snapshot_v1."+status+"(t,sub,jk,src)<>'READY' THEN RETURN; END IF;\n END LOOP;\n"
        changed.append(change(proof_sql,(gate,gate+" IF (SELECT "+feeds%"t,sub,x.source_job,x.source_generation,x.output_sha256,'GM',jk,expected_generation,chosen,NULL"+" FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.kind='A13_attribution_evidence') IS DISTINCT FROM false THEN RETURN; END IF;\n")))
    tables=rename(hold[hold.index('CREATE TABLE snapshot_v1.a01_hold_approval('):hold.index('CREATE OR REPLACE FUNCTION snapshot_v1.a01_sources_current')])
    tables=change(tables,("ARRAY['a13_public_approval','a13_public_snapshot','a13_public_revocation','queue_job','queue_grant','membership']","ARRAY['queue_job','queue_grant','membership']"),
        (" model text NOT NULL CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'),\n"," model text NOT NULL,\n"),
        ("credential_ref text NOT NULL CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')","credential_ref text NOT NULL"),
        (" PRIMARY KEY(tenant_id,subject,job_id,generation), UNIQUE(tenant_id,reservation_id),"," CONSTRAINT exact_provider_model_ref CHECK((model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture' AND credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')\n OR (model='deepseek-flash' AND credential_ref ~ '^deepseek-ref-[a-f0-9]{32}$')),\n PRIMARY KEY(tenant_id,subject,job_id,generation), UNIQUE(tenant_id,reservation_id),"))
    reserve=rename(function(roles,'reserve_a01_operating')).replace('CREATE OR REPLACE FUNCTION','CREATE FUNCTION')
    job=reserve[reserve.index(" SELECT * INTO q FROM"):reserve.index(" SELECT * INTO x FROM")];queue=reserve[reserve.index(" SELECT * INTO x FROM"):reserve.index(" -- Match existing vault")]
    late="least(a.grant_expiry,a.reservation_expiry,floor(extract(epoch FROM x.expires_at))::bigint,source_expiry)<a.lease_until OR a.lease_until<=extract(epoch FROM clock_timestamp()) OR q.deadline<=clock_timestamp()"
    again="source_expiry:=coalesce(snapshot_v1.a13_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha),0);"
    reserve=change(reserve,(job+queue,queue+job),
        (" source_expiry:=snapshot_v1.a13_sources_current"," -- Claim, send, promotion and revocation of this job take the same first lock, then the\n -- GA4 scope, sources, queue grant, job and budget in this order: a revocation is before\n -- or after the hold, and a hold is never left behind by one that was already committed.\n PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));\n PERFORM set_config('smarton.tenant',t,true);\n PERFORM snapshot_v1.ga4_scope_lock(t,s,c.ga4_account) FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation)=(t,s,j,g);\n source_expiry:=snapshot_v1.a13_sources_current"),
        ("scope_gen bigint,job_sha text)","scope_gen bigint,job_sha text,approved_lease bigint)"),("job_sha IS NULL OR NOT","job_sha IS NULL OR approved_lease IS NULL OR NOT"),
        ("a.job_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha)","a.job_sha,a.lease_until) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,approved_lease)\n OR EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_closed h WHERE (h.tenant_id,h.subject,h.job_id,h.generation)=(t,s,j,g))"),
        (" SELECT EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_binding"," -- Last look after every lock: what the claim will ask for has to outlive the lease now.\n "+again+"\n IF "+late+" THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;\n SELECT EXISTS(SELECT 1 FROM snapshot_v1.a13_hold_binding"),
        (" IF least(a.grant_expiry,a.reservation_expiry,a.lease_until,source_expiry)<=extract(epoch FROM clock_timestamp())\n OR q.deadline<=clock_timestamp() OR x.expires_at<=clock_timestamp()\n OR snapshot_v1.a13_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha) IS NULL THEN RAISE"," "+again+"\n IF "+late+" THEN RAISE"))
    tail=change(rename(hold[hold.index('REVOKE ALL ON FUNCTION snapshot_v1.reserve_a01_operating'):hold.index('RESET ROLE;\nCOMMIT;')]).replace('bigint,text,bigint,text)','bigint,text,bigint,text,bigint)'),
        ("NEW.policy_version<>'role-artifact-v2'","NEW.policy_version IN ('gm-strategy-v2','role-artifact-v2')"),("-- pre-035 historical","-- earlier historical"))
    who="session_user IN ('role_attempt_runtime','a13_hold_writer','a13_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')"
    source=''.join("CREATE POLICY a13_consent_source_read ON snapshot_v1."+t+" FOR SELECT TO snapshot_owner USING("+who+x+");\n"+
        ("" if t in ('ga4_live_observation','ga4_live_ok') else "CREATE POLICY a13_consent_source_lock ON snapshot_v1."+t+" FOR UPDATE TO snapshot_owner USING("+who+x+") WITH CHECK(false);\n")
        for t,x in (('ga4_live_binding',''),('ga4_live_observation',''),('ga4_live_ok',''),('connector_grant'," AND source='ga4_firebase'")))
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only. Apply after gm_timezone_lookup_v1 and role_deepseek_v1; the login roles a13_consent_approver,
-- a13_hold_writer, a13_hold_releaser and role_hold_releaser must exist. A13 reads the customer's own measurements. Before this file
-- nothing recorded which AI provider the customer agreed to, and any operating hold would do.
-- One consent row names the exact job, lease generation, scope, input set (role_job_sha256
-- covers every input id and digest), GA4 receipt with its property and stream, and one
-- provider. One approved hold names the model, configuration and key; a key that is stored
-- again gets a new reference, so the reference also fixes the key generation. Without both,
-- A13 is not claimed, sent, finished or promoted, for OpenAI as well as for DeepSeek.
-- A finished result is closed for A14, GM, the review and the customer when the consent is
-- revoked; the last review comes with role_deepseek_final_v1. Nothing sent is called back.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog;
DO $check$
 BEGIN
 IF to_regprocedure('snapshot_v1.role_job_provider(text,text,text,text,bigint)') IS NULL OR to_regclass('snapshot_v1.a13_provider_consent') IS NOT NULL THEN RAISE EXCEPTION 'role provider without A13 consent required'; END IF;
"""+owned([('customer_vault_worker_ready',ready),('attempt_current_row',now),('role_job_provider',provider),('budget_apply',budget),('promote_a13_draft',promote)]+[(n,b) for n,b,_ in users],'A13 schema differs from the reviewed one')+""" END;
$check$;
CREATE TABLE snapshot_v1.a13_provider_consent(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 worker_actor text NOT NULL,scope_grant_id text NOT NULL,scope_generation bigint NOT NULL CHECK(scope_generation>=1),
 job_sha256 text NOT NULL CHECK(job_sha256 ~ '^[a-f0-9]{64}$'),
 ga4_account text NOT NULL,ga4_property_id text NOT NULL,ga4_stream_id text NOT NULL,ga4_receipt_sha256 bytea NOT NULL CHECK(octet_length(ga4_receipt_sha256)=32),
 provider text NOT NULL CHECK(provider IN ('openai','deepseek')),consent_until bigint NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,ga4_receipt_sha256) REFERENCES snapshot_v1.ga4_live_observation(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.a13_consent_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a13_provider_consent(tenant_id,subject,job_id,generation));
CREATE TABLE snapshot_v1.a13_result_consent(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL,output_sha256 text NOT NULL CHECK(output_sha256 ~ '^[a-f0-9]{64}$'),
 target_role text NOT NULL CHECK(target_role IN ('A14','GM')),target_job text NOT NULL,target_generation bigint NOT NULL CHECK(target_generation BETWEEN 1 AND 2),
 model text NOT NULL CHECK((model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture') OR model='deepseek-flash'),
 consent_until bigint NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation,target_role,target_job,target_generation),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a13_provider_consent(tenant_id,subject,job_id,generation));
"""+''.join("""ALTER TABLE snapshot_v1.%s ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.%s FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.%s FROM PUBLIC;
CREATE POLICY a13_consent_read ON snapshot_v1.%s FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a13_consent_insert ON snapshot_v1.%s FOR INSERT TO snapshot_owner WITH CHECK(session_user='a13_consent_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
"""%((t,)*5) for t in ('a13_provider_consent','a13_consent_revocation','a13_result_consent'))+"""CREATE POLICY a13_consent_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='a13_consent_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a13_consent_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='a13_consent_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
"""+source+tables+"""-- Tenant only: a hidden row would look like "no hold"; the callers are owner functions.
CREATE POLICY role_provider_read ON snapshot_v1.a13_hold_approval FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY role_binding_read ON snapshot_v1.a13_hold_binding FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE FUNCTION snapshot_v1.a13_approve_provider(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,account text,property_id text,stream_id text,receipt_sha text,
 provider_value text,until_epoch bigint,attested_authorized boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_epoch bigint; m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user<>'a13_consent_approver' OR attested_authorized IS DISTINCT FROM true
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR t !~ '[^[:space:]]' OR NOT snapshot_v1.recovery_is_open() OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR account IS NULL OR account !~ '^[A-Za-z0-9_-]{1,96}$' OR property_id IS NULL OR property_id !~ '^[1-9][0-9]{0,18}$' OR stream_id IS NULL OR stream_id !~ '^[1-9][0-9]{0,18}$'
 OR receipt_sha IS NULL OR receipt_sha !~ '^[a-f0-9]{64}$'
 OR provider_value IS NULL OR provider_value NOT IN ('openai','deepseek') THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=now_epoch OR until_epoch>now_epoch+86400 THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A13' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a13_provider_consent(tenant_id,subject,job_id,generation,worker_actor,scope_grant_id,scope_generation,job_sha256,ga4_account,ga4_property_id,ga4_stream_id,ga4_receipt_sha256,provider,consent_until)
 VALUES(t,s,j,g,w,scope_id,scope_gen,job_sha,account,property_id,stream_id,decode(receipt_sha,'hex'),provider_value,until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a13_revoke_provider(t text,s text,j text,g bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a13_consent_approver' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 -- The dispatch of this job holds the same lock: a send is before or after, never beside.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation)=(t,s,j,g)) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a13_consent_revocation(tenant_id,subject,job_id,generation) VALUES(t,s,j,g) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
-- The time until which the consent and its GA4 receipt are good, or NULL. The provider is
-- the one of the approved hold of the same job: no hold, no provider, no source.
CREATE FUNCTION snapshot_v1.a13_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE c snapshot_v1.a13_provider_consent%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE; x snapshot_v1.connector_grant%ROWTYPE; until_value bigint;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','a13_hold_writer','a13_promotion_writer') OR t IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL; END IF;
 IF session_user='a13_hold_writer' THEN PERFORM set_config('smarton.tenant',t,true);
 ELSIF t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO c FROM snapshot_v1.a13_provider_consent q WHERE (q.tenant_id,q.subject,q.job_id,q.generation)=(t,s,j,g);
 IF NOT FOUND OR (c.worker_actor,c.scope_grant_id,c.scope_generation,c.job_sha256,c.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,snapshot_v1.role_job_provider('A13',t,s,j,g))
 OR EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation r WHERE (r.tenant_id,r.subject,r.job_id,r.generation)=(t,s,j,g)) THEN RETURN NULL; END IF;
 SELECT q.* INTO o FROM snapshot_v1.ga4_live_observation q JOIN snapshot_v1.ga4_live_ok k ON (k.tenant_id,k.subject,k.receipt_sha256)=(q.tenant_id,q.subject,q.receipt_sha256)
 WHERE q.tenant_id=t AND q.subject=s AND q.account=c.ga4_account AND q.receipt_sha256=c.ga4_receipt_sha256 AND k.decision='OK';
 IF NOT FOUND OR o.as_of>extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding q WHERE q.tenant_id=t AND q.subject=s AND q.account=o.account AND q.grant_generation=o.grant_generation
 AND q.binding_generation=o.binding_generation AND q.binding_sha256=o.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active OR (b.property_id,b.stream_id) IS DISTINCT FROM (c.ga4_property_id,c.ga4_stream_id) THEN RETURN NULL; END IF;
 SELECT * INTO x FROM snapshot_v1.connector_grant q WHERE q.tenant_id=t AND q.subject=s AND q.source='ga4_firebase' AND q.account=o.account AND q.generation=o.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.scope<>'property:read:sessions'
 OR x.generation IS DISTINCT FROM (SELECT max(q.generation) FROM snapshot_v1.connector_grant q WHERE q.tenant_id=t AND q.subject=s AND q.source='ga4_firebase' AND q.account=o.account)
 OR b.binding_generation IS DISTINCT FROM (SELECT max(q.binding_generation) FROM snapshot_v1.ga4_live_binding q WHERE q.tenant_id=t AND q.subject=s AND q.account=o.account AND q.grant_generation=o.grant_generation)
 THEN RETURN NULL; END IF;
 until_value:=least(c.consent_until,floor(extract(epoch FROM b.expires_at))::bigint,floor(x.expires_at)::bigint,o.as_of+172800);
 RETURN CASE WHEN until_value>extract(epoch FROM clock_timestamp()) THEN until_value END;
 END;$fn$;
-- The grant, the provider approval and the bound hold say the same, and the sources outlive the lease.
CREATE FUNCTION snapshot_v1.a13_grant_covered(t text,s text,j text,w text,g bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE r snapshot_v1.role_attempt_grant%ROWTYPE;
 BEGIN
 SELECT q.* INTO r FROM snapshot_v1.role_attempt_grant q JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(q.tenant_id,q.subject,q.job_id,q.lease_generation)
 JOIN snapshot_v1.a13_hold_approval h ON (h.tenant_id,h.subject,h.job_id,h.generation)=(q.tenant_id,q.subject,q.job_id,q.lease_generation)
 JOIN snapshot_v1.a13_hold_binding b ON (b.tenant_id,b.subject,b.job_id,b.generation,b.reservation_id)=(h.tenant_id,h.subject,h.job_id,h.generation,h.reservation_id)
 WHERE q.tenant_id=t AND q.subject=s AND q.job_id=j AND q.lease_generation=g AND q.role='A13' AND q.worker_actor=w AND h.worker_actor=w
  AND (h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.model,h.grant_expiry,h.reservation_expiry,h.lease_until)
   =(q.scope_grant_id,q.scope_generation,q.role_job_sha256,q.authority_sha256,q.reservation_id,q.model,q.grant_expires_at,q.reservation_expires_at,q.lease_until)
  AND h.amount::numeric*10000=q.reserved_microusd AND (p.authority_sha256,p.model,p.configuration_sha256,p.credential_ref)=(h.authority_sha,h.model,h.config_sha,h.credential_ref);
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN coalesce(snapshot_v1.a13_sources_current(t,s,j,w,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256)>=r.lease_until,false);
 END;$fn$;
-- A finished A13 result under the consent it was made with. The role that receives the
-- result has its own approval for its own provider; this is not that approval (see a13_feeds).
CREATE FUNCTION snapshot_v1.a13_result_allowed(t text,s text,j text,w text,g bigint,account text,receipt bytea,sending boolean) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation,c.worker_actor,c.ga4_account,c.ga4_receipt_sha256)=(t,s,j,g,w,account,receipt)
  AND (NOT sending OR c.consent_until>extract(epoch FROM clock_timestamp()))
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation r WHERE (r.tenant_id,r.subject,r.job_id,r.generation)=(c.tenant_id,c.subject,c.job_id,c.generation)));
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_result_allowed(text,text,text,text,bigint,text,bytea,boolean) FROM PUBLIC;
-- The finished result goes to the provider the customer named for A13, or to the one exact
-- job and model of a second consent. The approval of the receiving job is never enough.
-- Revoking the A13 consent closes both.
CREATE FUNCTION snapshot_v1.a13_feeds(t text,s text,j text,g bigint,digest text,role_value text,target text,target_gen bigint,model_value text,planned text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE chosen text;
 BEGIN
 chosen:=CASE WHEN model_value IS NULL THEN planned WHEN model_value='deepseek-flash' THEN 'deepseek' ELSE 'openai' END;
 -- Before a hold there is no model; this reader then only gets a digest of the sources.
 IF chosen IS NULL THEN RETURN session_user='gm_input_reader'; END IF;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation,c.provider)=(t,s,j,g,chosen))
  OR EXISTS(SELECT 1 FROM snapshot_v1.a13_result_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation,c.output_sha256,c.target_role,c.target_job,c.target_generation)=(t,s,j,g,digest,role_value,target,target_gen)
   AND c.consent_until>extract(epoch FROM clock_timestamp()) AND CASE WHEN model_value IS NULL THEN CASE WHEN c.model='deepseek-flash' THEN 'deepseek' ELSE 'openai' END=chosen ELSE c.model=model_value END);
 END;$fn$;
CREATE FUNCTION snapshot_v1.a13_approve_result(t text,s text,j text,g bigint,digest text,role_value text,target text,target_gen bigint,model_value text,until_epoch bigint,attested_authorized boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_epoch bigint;
 BEGIN
 IF session_user<>'a13_consent_approver' OR attested_authorized IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL OR NOT snapshot_v1.recovery_is_open()
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR role_value IS NULL OR role_value NOT IN ('A14','GM') OR target IS NULL OR target !~ '^[A-Za-z0-9_-]{1,64}$' OR target_gen IS NULL OR target_gen NOT BETWEEN 1 AND 2
 OR model_value IS NULL OR NOT ((model_value ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model_value !~ '^gpt-fixture') OR model_value='deepseek-flash') THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=now_epoch OR until_epoch>now_epoch+86400 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation)=(t,s,j,g))
 OR EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation r WHERE (r.tenant_id,r.subject,r.job_id,r.generation)=(t,s,j,g)) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a13_result_consent(tenant_id,subject,job_id,generation,output_sha256,target_role,target_job,target_generation,model,consent_until)
 VALUES(t,s,j,g,digest,role_value,target,target_gen,model_value,until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_feeds(text,text,text,bigint,text,text,text,bigint,text,text),snapshot_v1.a13_approve_result(text,text,text,bigint,text,text,text,bigint,text,bigint,boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.a13_approve_provider(text,text,text,text,bigint,text,bigint,text,text,text,text,text,text,bigint,boolean),snapshot_v1.a13_revoke_provider(text,text,text,bigint),
 snapshot_v1.a13_sources_current(text,text,text,text,bigint,text,bigint,text),snapshot_v1.a13_grant_covered(text,text,text,text,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a13_consent_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a13_approve_provider(text,text,text,text,bigint,text,bigint,text,text,text,text,text,text,bigint,boolean),snapshot_v1.a13_revoke_provider(text,text,text,bigint),snapshot_v1.a13_approve_result(text,text,text,bigint,text,text,text,bigint,text,bigint,boolean) TO a13_consent_approver;
"""+''.join(replaced(x) for x in changed)+CLOSED+reserve+tail+RELEASE+build_role_release()+'RESET ROLE;\nCOMMIT;\n'

def build_down(up,prior,before,undo,after=''):
    """The way back of one file: only from exactly its own state, and never over new data."""
    text=re.sub(r'--[^\n]*','',up);made=re.findall(r'CREATE FUNCTION snapshot_v1\.(\w+)\(',text);now=[(n,function(up,n)) for n in [n for n,_ in prior if 'CREATE OR REPLACE FUNCTION snapshot_v1.'+n+'(' in up]+made]
    old=dict(prior)
    return """-- GENERATED by tools/build_gm_deepseek_union.py; edit the sources or that file.
-- Proposal only: the way back of the file of the same name without _down. One transaction:
-- it refuses a changed schema and any row that the older rules would not allow, and it
-- never deletes such a row. Stop the workers first.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='5s';
DO $check$
 BEGIN
"""+before+owned(now,'schema is not the one this file takes back')+""" END;
$check$;
"""+undo+''.join('DROP FUNCTION snapshot_v1.'+n+';\n' for n in made)+''.join(replaced(old[n]) for n,_ in now if n in old and n not in made)+after+'RESET ROLE;\nCOMMIT;\n'
def build_downs(roles,final,a13):
    role_rows,final_rows,a13_rows=(OWNED[m] for m in ('role schema differs from the reviewed one','final review schema differs from the reviewed one','A13 schema differs from the reviewed one'))
    down={}
    down['role_deepseek_final_v1_down']=build_down(final,final_rows,'','')
    own=('a13_provider_consent','a13_consent_revocation','a13_result_consent','a13_hold_approval','a13_hold_closed','a13_hold_binding','a13_hold_release','role_hold_release')
    policies=[x for x in re.findall(r'CREATE POLICY (\w+)\s+ON snapshot_v1\.(\w+)',a13) if x[1] not in own]+[(n,t) for t in ('queue_job','queue_grant','membership') for n in ('a13_hold_source_read','a13_hold_source_lock')]
    empty="""DO $empty$ DECLARE tab text; BEGIN
 -- A CHECK reads every row of every customer; a query here would only see its own.
 FOREACH tab IN ARRAY ARRAY['"""+"','".join(own)+"""'] LOOP EXECUTE format('ALTER TABLE snapshot_v1.%I ADD CONSTRAINT nothing_here CHECK(false)',tab); END LOOP;
 EXCEPTION WHEN check_violation THEN RAISE EXCEPTION 'A13 consent or hold rows exist';
END $empty$;
"""
    down['a13_consent_hold_v1_down']=build_down(a13,a13_rows,""" IF EXISTS(SELECT 1 FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname LIKE 'gm\\_final\\_%' AND p.prosrc LIKE '%a13\\_result\\_allowed%') THEN RAISE EXCEPTION 'take back role_deepseek_final_v1 first'; END IF;
""",empty+'DROP TRIGGER a13_require_bound_hold ON snapshot_v1.role_attempt_grant;\nDROP TRIGGER a13_require_bound_provider ON snapshot_v1.production_provider_approval;\n'+''.join('DROP POLICY '+n+' ON snapshot_v1.'+t+';\n' for n,t in policies)+
        ''.join('DROP TABLE snapshot_v1.'+t+';\n' for t in reversed(own)),'REVOKE USAGE ON SCHEMA snapshot_v1 FROM a13_consent_approver,a13_hold_writer,a13_hold_releaser,role_hold_releaser;\n')
    back=lambda t,new,*olds:'ALTER TABLE snapshot_v1.'+t+' DROP CONSTRAINT '+new+';\n'+''.join('ALTER TABLE snapshot_v1.'+t+' ADD CONSTRAINT '+n+' '+c+';\n' for n,c in olds)
    undo=''.join(back(t,'known_provider',(t+'_provider_check',"CHECK(provider='openai')")) for t in ('a01_public_approval','a01_public_derived_consent','a02_source_approval','a14_history_approval'))
    for low,_,_ in JOB:
        h=low+'_hold_approval'
        undo+=back(h,'exact_provider_model_ref',(h+'_model_check',"CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture')"),(h+'_credential_ref_check',"CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')"))+'DROP POLICY role_provider_read ON snapshot_v1.'+h+';\n'
    union=read(OUT.name)
    for c in ('exact_fixture_or_production_model','provider_context_limit'):
        found=re.findall(r'ALTER TABLE snapshot_v1\.role_attempt_grant ADD CONSTRAINT '+c+r'\s+(CHECK\(.*?\));\n',re.sub(r'(?m)^--.*\n','',union),re.S)
        if len(found)!=1:raise SystemExit('grant constraint '+c)
        undo+=back('role_attempt_grant',c,(c,found[0]))
    down['role_deepseek_v1_down']=build_down(roles,role_rows,""" IF to_regclass('snapshot_v1.a13_provider_consent') IS NOT NULL THEN RAISE EXCEPTION 'take back a13_consent_hold_v1 first'; END IF;
""",undo)
    return {DB/(n+'.proposal.sql'):s for n,s in down.items()}

if __name__=='__main__':
    made={OUT:build(),FINAL:build_final()}
    if OUT.read_text()!=made[OUT] and sys.argv[1:]!=['--check']:OUT.write_text(made[OUT])
    made.update({ROLES:build_roles(),ROLES_FINAL:build_roles_final(),A13:build_a13()})
    made.update(build_downs(made[ROLES],made[ROLES_FINAL],made[A13]))
    if sys.argv[1:]==['--check']:sys.exit(0 if all(p.read_text()==t for p,t in made.items()) else 'union SQL differs from its sources')
    for p,t in made.items():p.write_text(t)
