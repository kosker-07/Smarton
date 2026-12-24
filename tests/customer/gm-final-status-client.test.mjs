import test from "node:test";
import assert from "node:assert/strict";
import {projectGMFinalStatus,GM_FINAL_STATES} from "../../web/customer/api.mjs";
import {gmFinalStatusProjection} from "../../web/customer/gm-final-status.mjs";
const shape=state=>({kind:"GM_FINAL_STATUS",state,generationAuthorized:false,executionAuthorized:false});
test("all five status values exact, no execution authorization",()=>{for(const state of GM_FINAL_STATES)assert.deepEqual(projectGMFinalStatus(shape(state)),shape(state));});
test("strict projection rejects any raw strategy, actor, identifier or permission",()=>{
 for(const extra of [{strategy:"raw"},{reviewer:"actor"},{jobId:"id"},{digest:"sha"},{generationAuthorized:true},{executionAuthorized:true},{state:"PUBLISHED"},{state:3},{kind:"GM_EVIDENCE_READINESS"}])
  assert.equal(projectGMFinalStatus({...shape("ACCEPTED_CURRENT"),...extra}),null);
});
test("only exact AVAILABLE envelope",()=>{
 assert.deepEqual(gmFinalStatusProjection({state:"AVAILABLE",finalStatus:shape("ACCEPTED_STALE")}),shape("ACCEPTED_STALE"));
 assert.equal(gmFinalStatusProjection({state:"AVAILABLE",finalStatus:shape("ACCEPTED_CURRENT"),raw:{}}),null);
 assert.equal(gmFinalStatusProjection({state:"UNAVAILABLE",finalStatus:shape("ACCEPTED_CURRENT")}),null);
});
