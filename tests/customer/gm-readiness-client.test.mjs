import test from "node:test";
import assert from "node:assert/strict";
import {createCookieSession,createCustomerClient,projectGMReadiness,GM_EVIDENCE_KEYS} from "../../web/customer/api.mjs";
import {gmReadinessProjection} from "../../web/customer/gm-readiness.mjs";
const origin="https://customer.example.invalid",A="a".repeat(64),B="b".repeat(64);
const inputs=Object.fromEntries(GM_EVIDENCE_KEYS.map((k,i)=>[k,i%2?"MISSING":"READY"]));
const body={kind:"GM_EVIDENCE_READINESS",inputs,allEvidenceReady:false,generationAuthorized:false};
const wire=(status,value,headers={})=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json",...headers}});
function fixture(){
 let tag=A,read=()=>wire(200,body,{"Cache-Control":"no-store","X-SMARTON-Session-View":tag});const calls=[];
 const fetchImpl=async(url,opts)=>{
   calls.push({url,opts});
   if(url.endsWith("/session/status"))return wire(200,{authenticated:true,viewTag:tag});
   assert.equal(url,origin+"/v1/observations/gm/readiness");assert.equal(opts.method,"GET");assert.equal(opts.body,null);assert.equal(opts.credentials,"same-origin");assert.equal(opts.headers.Authorization,undefined);
   return read();
 };
 const session=createCookieSession({origin,fetchImpl}),client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 return {session,client,calls,setTag:x=>{tag=x;},read:f=>{read=f;}};
}
test("closed six-category model with explicit no generation authority",()=>{
 const projected=projectGMReadiness(body);assert.deepEqual(projected,body);assert.ok(Object.isFrozen(projected.inputs));
 for(const bad of [{generationAuthorized:true},{allEvidenceReady:true},{inputs:{...inputs,raw:"data"}},{inputs:{...inputs,A01_competitor_profile:"APPROVED"}},{jobId:"secret"}])assert.equal(projectGMReadiness({...body,...bad}),null);
 const all=Object.fromEntries(GM_EVIDENCE_KEYS.map(k=>[k,"READY"]));
 assert.equal(projectGMReadiness({...body,inputs:all,allEvidenceReady:true}).generationAuthorized,false);
 assert.equal(gmReadinessProjection({state:"AVAILABLE",readiness:body,extra:true}),null);
});
test("fixed read-only cookie binding, cache and denial",async()=>{
 const f=fixture();await f.session.getAccount();
 assert.deepEqual(await f.client.gmReadiness(),{state:"AUTH_REQUIRED"});assert.deepEqual(await f.client.gmReadiness(B),{state:"AUTH_REQUIRED"});
 assert.equal(f.calls.filter(x=>x.url.endsWith("/gm/readiness")).length,0);
 assert.deepEqual(await f.client.gmReadiness(A),{state:"AVAILABLE",readiness:body});
 f.read(()=>wire(200,body,{"X-SMARTON-Session-View":A}));assert.deepEqual(await f.client.gmReadiness(A),{state:"UNVERIFIED"});
 f.read(()=>wire(403,{},{"Cache-Control":"no-store","X-SMARTON-Session-View":A}));assert.notEqual((await f.client.gmReadiness(A)).state,"AVAILABLE");
 f.read(()=>wire(200,{...body,generationAuthorized:true},{"Cache-Control":"no-store","X-SMARTON-Session-View":A}));assert.deepEqual(await f.client.gmReadiness(A),{state:"UNVERIFIED"});
});
test("stale current response after same-session pointer rotates is discarded",async()=>{
 const f=fixture();await f.session.getAccount();let release,start;
 const waiting=new Promise(r=>{start=r;});f.read(()=>{start();return new Promise(r=>{release=r;});});
 const pending=f.client.gmReadiness(A);await waiting;f.setTag(B);release(wire(200,body,{"Cache-Control":"no-store","X-SMARTON-Session-View":A}));
 assert.deepEqual(await pending,{state:"AUTH_REQUIRED"});
});
