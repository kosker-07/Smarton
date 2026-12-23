import json
from dataclasses import replace
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.role_execution import REVIEWED_MANIFEST,ExecutionKey,State
from test_role_execution import Spy
from test_contracts import fixture_policy
def run(role,version,flags,allow):
 s=Spy();e=next(e for e in json.loads(s.manifest)['skills'] if e['roles']==[role])
 c=ReviewedSkillLoader(s.manifest,expected_sha256=REVIEWED_MANIFEST,content=s.content,audit=lambda _:True).load(role,e['skill'],e['version'],e['digest'])
 s.policy=fixture_policy(c);s.key=ExecutionKey(s.key.tenant,s.key.subject,s.key.job_id,s.policy.job.actor_id,1)
 s.auth=replace(s.auth,key=s.key,role=role,skill=c.skill,skill_sha256=c.digest,envelope_sha256=c.envelope.digest,role_job=s.policy.job,policy_version=version)
 s.claim_mode='deny';r=s.build(**flags).execute(s.key)
 assert r.state is State.DENIED and not s.transports and not s.completions
 if allow: assert s.events.count('claim')==1 and 'audit:PRECLAIM' in s.events,(role,version,s.events)
 else: assert not any(x in s.events for x in ('claim','evidence','audit:SKILL_LOAD')),(role,version,s.events)
def main():
 n=0
 for role in ('GM','A01','A07','A08','A13','A15'):
  for label in ('policy-2','policy-one','held-v1','seo-aso-review-v1','role-artifact-v3','gm-strategy-v3','Policy-1','policy-1-extra'):
   for flags in ({},{'enable_gm_strategy_v2':True},{'enable_role_artifact_v2':True}):run(role,label,flags,False);n+=1
 for r in ('GM',*(f'A{i:02}' for i in range(1,16))):run(r,'policy-1',{},True);n+=1
 run('GM','gm-strategy-v2',{'enable_gm_strategy_v2':True},True);n+=1
 for r in ('A01','A02','A14'):run(r,'role-artifact-v2',{'enable_role_artifact_v2':True},True);n+=1
 for role,label,flags in (('A07','gm-strategy-v2',{'enable_gm_strategy_v2':True}),('A08','role-artifact-v2',{'enable_role_artifact_v2':True}),('GM','role-artifact-v2',{'enable_role_artifact_v2':True}),('GM','gm-strategy-v2',{}),('A01','role-artifact-v2',{}),('GM','policy-1',{'enable_gm_strategy_v2':True}),('A01','policy-1',{'enable_role_artifact_v2':True})):run(role,label,flags,False);n+=1
 assert n==171
 print('policy matrix cases passed',n,'no external calls')
if __name__=='__main__':main()
