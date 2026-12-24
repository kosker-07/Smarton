import test from "node:test";
import assert from "node:assert/strict";
import {createCustomerClient,parseUsdCap} from "../../web/customer/api.mjs";
const tag="a".repeat(64),secret="sk-synthetic-never-sent";
test("write-only cookie API projects only configured status",async()=>{
 let calls=[];
 const client=createCustomerClient({origin:"https://fixture.invalid",cookieSession:{mode:"cookie",getViewTag:()=>tag,verifyViewTag:async t=>t===tag},
   fetchImpl:async(url,opt)=>{calls.push({url,opt});return new Response(JSON.stringify({configured:!url.endsWith("/revoke")}),{status:200,headers:{"Content-Type":"application/json","X-SMARTON-Session-View":tag}})}});
 assert.deepEqual(await client.rotateProviderKey(secret,null,tag),{state:"CONFIGURED"});
 assert.equal(calls[0].opt.headers.Authorization,undefined);
 assert.equal(calls[0].opt.headers["X-SMARTON-CSRF"],"1");
 assert.deepEqual(JSON.parse(calls[0].opt.body),{apiKey:secret,monthlyCapMinor:null});
 assert.deepEqual(await client.setProviderCap(100,tag),{state:"CONFIGURED"});
 assert.deepEqual(await client.revokeProviderKey(tag),{state:"REVOKED"});
 assert.equal(calls.length,3);
});
test("no browser bearer, malformed cap or echo disclosure",async()=>{
 const bearer=createCustomerClient({origin:"https://fixture.invalid",getSessionToken:()=>"not-real-token-fixture",fetchImpl:async()=>{throw Error("unexpected")}});
 assert.equal((await bearer.rotateProviderKey(secret,null,tag)).state,"INVALID_REQUEST");
 let calls=0;
 const client=createCustomerClient({origin:"https://fixture.invalid",cookieSession:{mode:"cookie",getViewTag:()=>tag,verifyViewTag:async()=>true},
   fetchImpl:async()=>{calls++;return new Response(JSON.stringify({configured:true,key:secret}),{status:200,headers:{"Content-Type":"application/json","X-SMARTON-Session-View":tag}})}});
 assert.equal((await client.rotateProviderKey(secret,0,tag)).state,"INVALID_REQUEST");assert.equal(calls,0);
 const result=await client.rotateProviderKey(secret,null,tag);
 assert.equal(result.state,"UNKNOWN_EXTERNAL");assert.ok(!JSON.stringify(result).includes(secret));
});

test("delivery status is exact cookie-bound administrative metadata only",async()=>{
 const origin="https://customer.example.invalid",tag="a".repeat(64);
 const calls=[];
 const session={mode:"cookie",getViewTag:()=>tag,verifyViewTag:async x=>x===tag};
 const client=createCustomerClient({origin,cookieSession:session,fetchImpl:async(url,opt)=>{
   calls.push({url,opt});
   return new Response(JSON.stringify({deliveryAuthorized:true,configured:false,monthlyCapMinor:null}),{status:200,headers:{"Content-Type":"application/json","X-SMARTON-Session-View":tag}});
 }});
 assert.deepEqual(await client.providerKeyStatus(tag),{state:"AVAILABLE",deliveryAuthorized:true,configured:false,monthlyCapMinor:null});
 assert.equal(calls[0].url,origin+"/v1/admin/provider-key/status");assert.equal(calls[0].opt.method,"GET");assert.equal(calls[0].opt.headers.Authorization,undefined);
 assert.equal(calls[0].opt.headers["X-SMARTON-Session-View"],tag);
});
test("delivery status rejects metadata echo or unauthorized state",async()=>{
 const origin="https://customer.example.invalid",tag="a".repeat(64);
 const session={mode:"cookie",getViewTag:()=>tag,verifyViewTag:async x=>x===tag};
 for(const [status,body,state] of [[403,{},"DENIED"],[503,{},"UNAVAILABLE"],[200,{deliveryAuthorized:false,configured:false,monthlyCapMinor:null},"UNVERIFIED"],[200,{deliveryAuthorized:true,configured:true,monthlyCapMinor:10000,apiKey:"synthetic"},"UNVERIFIED"]]){
  const client=createCustomerClient({origin,cookieSession:session,fetchImpl:async()=>new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json","X-SMARTON-Session-View":tag}})});
  assert.deepEqual(await client.providerKeyStatus(tag),{state});
 }
});

test("USD cap parsed as explicit positive minor units, no floating rounding",()=>{
 assert.equal(parseUsdCap("100"),10000);assert.equal(parseUsdCap("125,50"),12550);
 assert.equal(parseUsdCap("0.01"),1);assert.equal(parseUsdCap("90071992547409.91"),Number.MAX_SAFE_INTEGER);
 for(const value of ["","0","-1","1e2","1,000","90071992547409.92","1.001"," 100",null])assert.equal(parseUsdCap(value),null);
});
