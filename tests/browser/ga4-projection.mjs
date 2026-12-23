import assert from "node:assert/strict";
import {projectGA4Observation,createCustomerClient} from "../../web/customer/api.mjs";
import {ga4Projection} from "../../web/customer/ga4.mjs";
const now=Math.floor(Date.now()/1000),tag="a".repeat(64),origin="https://fixture.invalid";
const observation={source:"ga4_firebase",metric:"sessions",day:"2026-12-22",asOf:now,sessions:0};
assert.deepEqual(projectGA4Observation(observation),observation);
for(const invalid of [{...observation,sessions:-1},{...observation,sessions:false},{...observation,sessions:-0},{...observation,day:"2026-02-30"},{...observation,asOf:now-172801},{...observation,asOf:now+1},{...observation,account:"foo"},{...observation,metric:"users"}])assert.equal(projectGA4Observation(invalid),null);
assert.equal(ga4Projection({state:"NOT_FOUND"}),null);
let binding=tag;
const session={mode:"cookie",getViewTag:()=>binding,verifyViewTag:async x=>x===binding};
function client(status,headers={},body=observation){
 return createCustomerClient({origin,cookieSession:session,fetchImpl:async (url,opts)=>{
  assert.equal(url,origin+"/v1/observations/ga4/latest");assert.equal(opts.method,"GET");assert.equal(opts.credentials,"same-origin");
  assert.equal(opts.headers["X-SMARTON-Session-View"],tag);
  return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json",...headers}});
 }});
}
const headers={"cache-control":"no-store","x-smarton-session-view":tag};
assert.deepEqual(await client(200,headers).ga4Latest(tag),{state:"AVAILABLE",observation});
assert.deepEqual(await client(404,headers,{}).ga4Latest(tag),{state:"NOT_FOUND"});
assert.deepEqual(await client(200,{"x-smarton-session-view":tag}).ga4Latest(tag),{state:"UNVERIFIED"});
assert.deepEqual(await client(200,{"cache-control":"no-store","x-smarton-session-view":"b".repeat(64)}).ga4Latest(tag),{state:"AUTH_REQUIRED"});
assert.deepEqual(await client(200,headers).ga4Latest("bad"),{state:"AUTH_REQUIRED"});
binding="c".repeat(64);
assert.deepEqual(await client(200,headers).ga4Latest(tag),{state:"AUTH_REQUIRED"});
console.log("PASS: 16 strict GA4 projection and customer session transport cases");
