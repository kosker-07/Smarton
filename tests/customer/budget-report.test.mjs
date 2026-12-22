import test from "node:test";
import assert from "node:assert/strict";
import {createCustomerClient,createCookieSession,validBudgetScope,projectBudgetReport} from "../../web/customer/api.mjs";
import {budgetMinor} from "../../web/customer/locale.mjs";
const origin="https://customer.example.invalid",token="fixture-bearer-00001",A="a".repeat(64),B="b".repeat(64);
const scope=Object.freeze({kind:"operating",periodStart:"2026-12-01",currency:"USD"});
const report={schemaVersion:1,...scope,unit:"minor_currency_unit",capMinor:1000,heldMinor:200,settledMinor:300,unknownHeldMinor:50,unknownHoldCount:2,availableMinor:500};
const zero={...report,capMinor:0,heldMinor:0,settledMinor:0,unknownHeldMinor:0,unknownHoldCount:0,availableMinor:0};
const response=(code,value,headers={})=>new Response(JSON.stringify(value),{status:code,headers:{"Content-Type":"application/json",...headers}});
const bearer=handler=>createCustomerClient({origin,getSessionToken:()=>token,fetchImpl:handler});
test("explicit scope required, no client auth identifiers or malformed date/currency",async()=>{
 for(const s of [{...scope,kind:"ad"},{...scope,periodStart:"1999-12-01"},{...scope,periodStart:"2026-13-01"},{...scope,periodStart:"2026-12-02"},{...scope,periodStart:"2026-12-01\n"},{...scope,currency:"JPY"},{...scope,tenant:"other"},{...scope,grant_id:"fake"},{}]){
  assert.equal(validBudgetScope(s),false);let calls=0;
  assert.deepEqual(await bearer(()=>{calls++;}).budgetReport(s),{state:"INVALID_REQUEST"});assert.equal(calls,0);
 }
 assert(validBudgetScope(scope));
});
test("exact server scope and ledger invariant, zeros verified",async()=>{
 for(const r of [report,zero]){
  const client=bearer((url,opt)=>{assert.equal(url,origin+"/v1/budgets/operating/2026-12-01/USD");assert.equal(opt.method,"GET");assert.equal(opt.body,null);assert.equal(opt.credentials,"omit");assert.equal(opt.headers.Authorization,"Bearer "+token);return response(200,r);});
  const result=await client.budgetReport(scope,token);assert.deepEqual(result,{state:"AVAILABLE",report:r});assert(Object.isFrozen(result.report));
 }
});
test("mismatch, extra keys, malformed amounts and impossible unknown holds reject",async()=>{
 for(const invalid of [{...report,currency:"EUR"},{...report,kind:"ads"},{...report,periodStart:"2026-11-01"},{...report,unit:"USD"},{...report,schemaVersion:2},{...report,tenant:"secret"},{...report,providerCostMinor:50},
  {...report,capMinor:1001},{...report,heldMinor:-1},{...report,unknownHeldMinor:201},{...report,unknownHoldCount:0},{...report,unknownHoldCount:51},{...report,unknownHeldMinor:0},{...report,settledMinor:"300"},{...report,availableMinor:1.5},{...report,capMinor:Number.MAX_SAFE_INTEGER+1},{}]){
  assert.equal(projectBudgetReport(scope,invalid),null);assert.deepEqual(await bearer(()=>response(200,invalid)).budgetReport(scope),{state:"UNVERIFIED"});
 }
});
test("non200 never exposes money, duplicate JSON denied",async()=>{
 for(const [status,state] of [[401,"AUTH_REQUIRED"],[403,"DENIED"],[404,"NOT_FOUND"],[503,"UNAVAILABLE"]])
  assert.deepEqual(await bearer(()=>response(status,report)).budgetReport(scope),{state});
 const dup=JSON.stringify(report).replace('"capMinor":1000','"capMinor":1000,"capMinor":1001');
 assert.deepEqual(await bearer(()=>new Response(dup,{status:200,headers:{"Content-Type":"application/json"}})).budgetReport(scope),{state:"UNAVAILABLE"});
});
test("exact two decimal currency formatter does not round MAX_SAFE or invent absent zero",()=>{
 const n=Number.MAX_SAFE_INTEGER;
 assert.match(budgetMinor("en",n,"USD"),/90,071,992,547,409\.91/);
 assert.match(budgetMinor("tr",n,"TRY"),/90\.071\.992\.547\.409,91/);
 assert.match(budgetMinor("en",0,"USD"),/0\.00/);
 assert.equal(budgetMinor("tr",null,"TRY"),"Veri yok");
});
test("cookie auth uses exact view tag and refuses late other session",async()=>{
 let tag=A,release,started;const wait=new Promise(r=>{started=r});
 const fetchImpl=async(url,opt)=>{
  assert.equal(opt.credentials,"same-origin");assert.equal(opt.headers.Authorization,undefined);
  if(url.endsWith("/session/status"))return response(200,{authenticated:true,viewTag:tag});
  assert.equal(opt.headers["X-SMARTON-Session-View"],A);started();
  return new Promise(r=>{release=()=>r(response(200,report,{"X-SMARTON-Session-View":A}));});
 };
 const session=createCookieSession({origin,fetchImpl});await session.getAccount();
 const client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 const pending=client.budgetReport(scope,A);await wait;tag=B;release();
 assert.deepEqual(await pending,{state:"AUTH_REQUIRED"});
});
