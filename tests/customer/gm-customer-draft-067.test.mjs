import test from "node:test";
import assert from "node:assert/strict";
import {projectGMCustomerDraft} from "../../web/customer/api.mjs";
const loc=(tr,en)=>({tr,en});
const sample=()=>({kind:"GM_FINAL_DRAFT",generationAuthorized:false,executionAuthorized:false,strategy:{objective:loc("Organik görünürlük","Organic visibility"),recommendations:[{title:loc("Ölçümü incele","Review measurement"),rationale:loc("Kaliteyi doğrula","Confirm quality"),channel:"analytics",proposed_work:"improve_measurement",metric:"sessions",horizon:"next_7_days",priority:"high"}],limitations:[loc("Harcama yok","No spending")]}});
test("exact bilingual current content",()=>assert.deepEqual(projectGMCustomerDraft(sample()),sample()));
test("reject unknown/raw provider IDs, evidence, execution flags",()=>{for(const k of ["receipt","artifact","provider","credential","evidence_ids","job_id"]){const x=sample();x.strategy.recommendations[0][k]="forbidden";assert.equal(projectGMCustomerDraft(x),null);}const x=sample();x.executionAuthorized=true;assert.equal(projectGMCustomerDraft(x),null)});
test("reject unsafe text, missing language and malformed options",()=>{for(const raw of ["https://example.invalid","<script>","123456789","sk-example-secret","name@example.com","\u202efoo"]){const x=sample();x.strategy.objective.en=raw;assert.equal(projectGMCustomerDraft(x),null);}const x=sample();delete x.strategy.objective.tr;assert.equal(projectGMCustomerDraft(x),null);const y=sample();y.strategy.recommendations[0].proposed_work="publish";assert.equal(projectGMCustomerDraft(y),null)});
