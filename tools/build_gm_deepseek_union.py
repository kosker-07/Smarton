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
ready=change(function(exact,'customer_vault_gm_ready'),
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
claim=change(function(exact,'claim_preapproved_gm'),("ref_value !~ '^ref-[A-Za-z0-9_-]{1,90}$'","ref_value !~ '^(ref-[A-Za-z0-9_-]{1,90}|deepseek-ref-[a-f0-9]{32})$'"))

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
-- A DeepSeek GM job needs only the DeepSeek vault. Its A01/A02/A14 sources must
-- still be accepted work made with OpenAI: those roles have no DeepSeek path, so a
-- customer who never had an OpenAI key cannot get a GM draft yet.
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
-- provider's vault neither helps nor blocks. Every other gate is unchanged. The
-- A01/A02/A14 sources of the draft must still be accepted work made with OpenAI.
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

if __name__=='__main__':
    made={OUT:build(),FINAL:build_final()}
    if sys.argv[1:]==['--check']:sys.exit(0 if all(p.read_text()==t for p,t in made.items()) else 'union SQL differs from its sources')
    for p,t in made.items():p.write_text(t)
