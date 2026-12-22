import test from "node:test";
import assert from "node:assert/strict";
import {createCustomerClient,createCookieSession,QUEUE_KEYS} from "../../web/customer/api.mjs";
const origin="https://customer.example.invalid",token="fixture-bearer-00001",A="a".repeat(64),B="b".repeat(64);
const counts=Object.fromEntries(QUEUE_KEYS.map((k,i)=>[k,i]));
const response=(code,value,headers={})=>new Response(JSON.stringify(value),{status:code,headers:{"Content-Type":"application/json",...headers}});
const bearer=handler=>createCustomerClient({origin,getSessionToken:()=>token,fetchImpl:handler});
test("exact zero and positive scoped queue read, bearer compatible",async()=>{
 for(const c of [Object.fromEntries(QUEUE_KEYS.map(k=>[k,0])),counts]){
  const client=bearer((url,opt)=>{assert.equal(url,origin+"/v1/jobs/status");assert.equal(opt.method,"GET");assert.equal(opt.headers.Authorization,"Bearer "+token);assert.equal(opt.credentials,"omit");assert.equal(opt.body,null);return response(200,{counts:c});});
  const result=await client.queueStatus();assert.deepEqual(result,{state:"AVAILABLE",counts:c});assert(Object.isFrozen(result.counts));
 }
});
test("unexpected/missing fields, negative fractional huge or string counts fail closed",async()=>{
 const invalid=[{counts:{...counts,extra:1}},{counts:{...counts,planned:-1}},{counts:{...counts,running:1.5}},
  {counts:{...counts,failed:Number.MAX_SAFE_INTEGER+1}},{counts:{...counts,planned:"0"}},
  {counts:{...counts,planned:null}},{counts:{...counts,accepted:true}},{counts:["0"]},{counts,source:"fake"},
  {counts:Object.fromEntries(QUEUE_KEYS.slice(0,-1).map(k=>[k,0]))},{}];
 for(const value of invalid)assert.deepEqual(await bearer(()=>response(200,value)).queueStatus(),{state:"UNVERIFIED"});
 const raw='{"counts":{"planned":0,"running":0,"review_pending":0,"accepted":0,"retry_wait":0,"failed":0,"unknown_external":0,"planned":1}}';
 assert.deepEqual(await bearer(()=>new Response(raw,{status:200,headers:{"Content-Type":"application/json"}})).queueStatus(),{state:"UNAVAILABLE"});
});
test("401 403 503 never yield zero counts or data",async()=>{
 for(const [code,state] of [[401,"AUTH_REQUIRED"],[403,"DENIED"],[503,"UNAVAILABLE"]])
  for(const value of [{},{counts}])assert.deepEqual(await bearer(()=>response(code,value)).queueStatus(),{state});
});
test("expected binding mismatch prevents cross-session read",async()=>{
 let calls=0;const client=bearer(()=>{calls++;return response(200,{counts});});
 assert.deepEqual(await client.queueStatus("another-token-00001"),{state:"AUTH_REQUIRED"});assert.equal(calls,0);
});
test("cookie exact tag and current status, same origin, no bearer",async()=>{
 let tag=A,calls=0;
 const fetchImpl=async(url,opt)=>{
   assert.equal(opt.credentials,"same-origin");assert.equal(opt.headers.Authorization,undefined);
   if(url.endsWith("/status")&&!url.endsWith("/jobs/status"))return response(200,{authenticated:true,viewTag:tag});
   calls++;assert.equal(opt.headers["X-SMARTON-Session-View"],A);return response(200,{counts},{"X-SMARTON-Session-View":A});
 };
 const session=createCookieSession({origin,fetchImpl});await session.getAccount();
 const client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 assert.equal((await client.queueStatus(A)).state,"AVAILABLE");assert.equal(calls,1);
 tag=B;assert.deepEqual(await client.queueStatus(A),{state:"AUTH_REQUIRED"});assert.equal(calls,1);
});
test("late cookie queue response from A cannot display for authenticated B",async()=>{
 let tag=A,release,started;const wait=new Promise(r=>{started=r});
 const fetchImpl=async(url)=>{
   if(url.endsWith("/session/status"))return response(200,{authenticated:true,viewTag:tag});
   started();return new Promise(r=>{release=()=>r(response(200,{counts},{"X-SMARTON-Session-View":A}));});
 };
 const session=createCookieSession({origin,fetchImpl});await session.getAccount();
 const client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 const pending=client.queueStatus(A);await wait;tag=B;release();
 assert.deepEqual(await pending,{state:"AUTH_REQUIRED"});
});
