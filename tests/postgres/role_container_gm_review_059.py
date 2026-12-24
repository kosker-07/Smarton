"""Disposable-only separated EVIDENCE, PASS, and final acceptance processes."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json,os
import psycopg
from internal.runtime.role_process_preflight import (PLAN,CA,REVIEW_MANIFEST_SHA,dsn_name,read_plan,parse_dsn,manifest_roles,verify_connection)
from internal.runtime.worker_authority import read_secret
from internal.runtime.gm_final_review import GMFinalReview,verify_gm_content,pass_digest
from internal.skills.role_execution import ExecutionKey
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob,ArtifactReference
SOURCE='gm_final_source_reader'
WRITER='gm_final_review_writer'
ROLES={'evidence':(SOURCE,'artifact_evidence_writer'),'review':(SOURCE,'artifact_reviewer','artifact_reader'),'accept':(WRITER,'artifact_reviewer','artifact_reader'),'current':(WRITER,)}
def need(v):
    if not v:raise AssertionError('059 review process invariant')
def h(raw):return sha256(raw).hexdigest()
def main():
    need(os.getenv('SMARTON_059_DISPOSABLE_ONLY')=='yes')
    need(not any(k.startswith('PG') or k in ('OPENAI_API_KEY','OPENAI_TOKEN','SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    root=Path('/run/secrets');inp=Path('/fixture-input')
    plan=read_plan(read_secret(root/PLAN,16384));read_secret(root/CA,65536)
    need(plan.process=='GM_INDEPENDENT_REVIEW' and plan.database=='smarton_w07_service')
    spec=json.loads(read_secret(inp/'fixture.json',16384));phase=spec['phase']
    need(set(spec)=={'phase','producer','evidenceActor','reviewer','proof','verdict','sources','target','expectedCurrent'} and phase in ROLES)
    roles=ROLES[phase]
    need({p.name for p in root.iterdir()}=={PLAN,CA,*map(dsn_name,roles)})
    cfg={r:parse_dsn(read_secret(root/dsn_name(r),4096),r,plan.database) for r in roles}
    need(all(v['host']=='role057-pg16' and v.get('port','5432')=='5432' for v in cfg.values()) and len({v['password'] for v in cfg.values()})==len(cfg))
    strict=manifest_roles(Path('/app/deploy/smarton/role-release-049.review.json').read_bytes())
    strict={**strict,SOURCE:{'functions':[GMFinalReview._SIGS[0]],'tablePrivilegeException':False,'zeroParameterLogging':False},WRITER:{'functions':list(GMFinalReview._SIGS),'tablePrivilegeException':False,'zeroParameterLogging':False}}
    def factory(role):
        def connect():
            need(role in cfg)
            return psycopg.connect(**cfg[role],autocommit=False)
        return connect
    for r in roles:
        with closing(factory(r)()) as db:verify_connection(db,r,plan.database,strict)
    key=ExecutionKey(plan.scope.tenant,plan.scope.subject,plan.job,spec['producer'],plan.generation);parent=plan.role_job_sha
    evidence,reviewer=spec['evidenceActor'],spec['reviewer']
    need(len({evidence,reviewer,key.worker_actor,key.subject})==4)
    need(plan.scope.actor==(evidence if phase=='evidence' else reviewer))
    if phase=='current':
        need(set(p.name for p in inp.iterdir())=={'fixture.json'})
        result=GMFinalReview(factory(WRITER),expected_database=plan.database).accepted_current(key,parent,reviewer)
        need(result is spec['expectedCurrent'])
        print(json.dumps({'result':result,'phase':phase,'actualTlsRoles':len(roles),'externalProviderCalls':0}),flush=True);return
    need({p.name for p in inp.iterdir()}=={'fixture.json','artifact.json','sources'})
    raw=read_secret(inp/'artifact.json',65536);need(h(raw)==parent)
    entries=spec['sources'];need(len(entries)==4)
    mapping={}
    for item in entries:
        k=ExecutionKey(**item['key']);digest=item['digest'];name=item['file']
        need(k.tenant==key.tenant and k.subject==key.subject and name==digest+'.json' and (k,digest) not in mapping)
        data=read_secret(inp/'sources'/name,16384);need(h(data)==digest);mapping[(k,digest)]=data
    need({p.name for p in (inp/'sources').iterdir()}=={e['file'] for e in entries})
    source_role=SOURCE if phase!='accept' else WRITER
    # Only exact source role may read the proof; it has no final accept grant.
    with closing(factory(source_role)()) as db:
        with db.transaction():
            db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
            db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
            rows=db.execute('SELECT * FROM snapshot_v1.read_gm_final_sources(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,parent,evidence if phase=='evidence' else reviewer)).fetchall()
            if phase!='accept':need(db.execute("SELECT has_function_privilege(current_user,'snapshot_v1.accept_gm_final(text,text,text,bigint,text,text)','EXECUTE')").fetchone()==(False,))
    used=set()
    def get(k,d):
        used.add((k,d));return mapping.get((k,d))
    check=verify_gm_content(key,raw,parent,rows,get,evidence)
    need(used==set(mapping) and check.proof_sha==spec['proof'] and pass_digest(check,reviewer)==spec['verdict'])
    arts=ArtifactAuthority(*(factory(r) for r in ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')),expected_database=plan.database)
    j=ArtifactJob(key.subject,key.job_id,key.lease_generation)
    ev=ArtifactActor(key.tenant,evidence,'EVIDENCE',True);rv=ArtifactActor(key.tenant,reviewer,'A15',True)
    proof_id='gm-final-proof-'+parent[:24];verdict_id='gm-final-verdict-'+parent[:24]
    if phase=='evidence':
        target=ArtifactReference(**spec['target']);need((target.digest,target.producer_id,target.provenance)==(parent,key.worker_actor,'IMMUTABLE_ARTIFACT'))
        result=arts.record_verified_test(ev,j,proof_id,check.proof_sha,target,verified_test=True);need(result=='registered')
    else:
        target=arts.read(rv,j,'draft-'+parent,review_target=True);proof=arts.read(rv,j,proof_id)
        need(target is not None and proof is not None and (target.digest,target.producer_id,proof.digest,proof.target_sha256)==(parent,key.worker_actor,check.proof_sha,parent))
        if phase=='review':
            result=arts.record_independent_review(rv,j,verdict_id,spec['verdict'],target,proof,'PASS',independently_verified=True);need(result=='registered')
        else:
            verdict=arts.read(rv,j,verdict_id)
            need(verdict is not None and (verdict.digest,verdict.target_sha256,verdict.reviewer_id,verdict.verdict)==(spec['verdict'],parent,reviewer,'PASS'))
            result=GMFinalReview(factory(WRITER),expected_database=plan.database).accept(key,parent,reviewer);need(result is True)
    print(json.dumps({'result':result,'phase':phase,'actualTlsRoles':len(roles),'sourceProofSHA':check.proof_sha,'verdictSHA':spec['verdict'],'externalProviderCalls':0}),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:
        from internal.runtime.role_process_preflight import StartupBlocked
        print(json.dumps({'fixtureFailure':type(exc).__name__,'fixedReason':str(exc) if type(exc)is StartupBlocked else 'fixture_invariant_or_dependency'}),flush=True)
        raise SystemExit(78) from None
