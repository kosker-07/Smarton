import test from "node:test";
import assert from "node:assert/strict";
import {createCookieSession,createCustomerClient,projectA13Analysis} from "../../web/customer/api.mjs";
import {a13Projection} from "../../web/customer/a13.mjs";
const origin="https://customer.example.invalid",A="a".repeat(64),B="b".repeat(64);
const body={kind:"A13_ANALYSIS_DRAFT",source:"OPENAI_GPT",actionCodes:["draft_attribution_evidence"],modelConfidence:0.75,evidenceCount:3,reviewState:"REVIEW_PENDING",finalStrategy:false};
const wire=(status,value,headers={})=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json",...headers}});
function fixture(){
 let tag=A,read=()=>wire(200,body,{"Cache-Control":"no-store","X-SMARTON-Session-View":tag});
 const calls=[];
 const fetchImpl=async(url,opts)=>{
   calls.push({url,opts});
   if(url.endsWith("/session/status"))return wire(200,{authenticated:true,viewTag:tag});
   assert.equal(url,origin+"/v1/observations/a13/latest");
   assert.equal(opts.method,"GET");assert.equal(opts.body,null);assert.equal(opts.credentials,"same-origin");assert.equal(opts.headers.Authorization,undefined);
   return read();
 };
 const session=createCookieSession({origin,fetchImpl}),client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 return {session,client,calls,setTag:x=>{tag=x;},read:f=>{read=f;}};
}
test("closed safe A13 projection and immutable actions",()=>{
 const output=projectA13Analysis(body);assert.deepEqual(output,body);assert.ok(Object.isFrozen(output.actionCodes));
 for(const change of [{finalStrategy:true},{source:"UNKNOWN"},{reviewState:"APPROVED"},{evidenceCount:4},{modelConfidence:NaN},{modelConfidence:1.1},{actionCodes:["draft_attribution_evidence","draft_attribution_evidence"]},{actionCodes:["publish_campaign"]},{raw:"private data"},{jobId:"raw"}])assert.equal(projectA13Analysis({...body,...change}),null);
 assert.equal(a13Projection({state:"AVAILABLE",analysis:body,extra:true}),null);
 assert.deepEqual(projectA13Analysis({...body,reviewState:"ACCEPTED",actionCodes:[]}).actionCodes,[]);
});
test("cookie-only exact binding and no-store",async()=>{
 const f=fixture();await f.session.getAccount();
 assert.deepEqual(await f.client.a13Latest(),{state:"AUTH_REQUIRED"});
 assert.deepEqual(await f.client.a13Latest(B),{state:"AUTH_REQUIRED"});
 assert.equal(f.calls.filter(x=>x.url.endsWith("/a13/latest")).length,0);
 assert.deepEqual(await f.client.a13Latest(A),{state:"AVAILABLE",analysis:body});
 f.read(()=>wire(200,body,{"X-SMARTON-Session-View":A}));
 assert.deepEqual(await f.client.a13Latest(A),{state:"UNVERIFIED"});
 f.read(()=>wire(200,body,{"Cache-Control":"no-store","X-SMARTON-Session-View":B}));
 assert.deepEqual(await f.client.a13Latest(A),{state:"AUTH_REQUIRED"});
 f.read(()=>wire(404,{},{"Cache-Control":"no-store","X-SMARTON-Session-View":A}));
 assert.notEqual((await f.client.a13Latest(A)).state,"AVAILABLE");
});
test("old real-shape response discarded after pointer rotation",async()=>{
 const f=fixture();await f.session.getAccount();let release,start;
 const waiting=new Promise(r=>{start=r});
 f.read(()=>{start();return new Promise(r=>{release=r;});});
 const pending=f.client.a13Latest(A);await waiting;f.setTag(B);release(wire(200,body,{"Cache-Control":"no-store","X-SMARTON-Session-View":A}));
 assert.deepEqual(await pending,{state:"AUTH_REQUIRED"});
});
