import {test} from "node:test";
import assert from "node:assert/strict";
import {createCustomerClient,PROFILE_KINDS,projectCustomerProfile} from "../../web/customer/api.mjs";
const tag="a".repeat(64),other="b".repeat(64),origin="https://fixture.invalid",hash="c".repeat(64);
const body=(kind="brand",payload={name:"Example",primary_color:"#AABBCC"},version=3)=>({kind,payload,version,source_key:"fixture-approved",payload_sha256:hash,valid_until:2000000000});
function response(value,status=200,view=tag,cache="no-store"){return new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json","Cache-Control":cache,"X-SMARTON-Session-View":view}})}
function client(f,{binding=tag,verify=()=>true}={}){
 return createCustomerClient({origin,cookieSession:{mode:"cookie",getViewTag:()=>binding,verifyViewTag:verify},fetchImpl:f});
}
test("fixed authenticated current and explicit historical endpoints use cookie view, no write or fallback",async()=>{
 const seen=[];const c=client((url,opts)=>{seen.push([url,opts]);return response(body("brand",{name:"Example"},url.endsWith("/1")?1:3))});
 const cur=await c.profileLatest("brand",tag),old=await c.profileVersion("brand",1,tag);
 assert.equal(cur.state,"AVAILABLE");assert.equal(cur.profile.version,3);assert.equal(cur.profile.sourceKey,"fixture-approved");
 assert.equal(old.profile.version,1);assert.equal(Object.isFrozen(cur.profile.payload),true);
 assert.deepEqual(seen.map(x=>x[0]),[origin+"/v1/profiles/brand/latest",origin+"/v1/profiles/brand/versions/1"]);
 assert.ok(seen.every(([,o])=>o.method==="GET"&&o.credentials==="same-origin"&&o.cache==="no-store"&&o.headers["X-SMARTON-Session-View"]===tag&&!o.headers.Authorization&&!o.headers["X-SMARTON-CSRF"]));
});
test("revocation and expiry never fetch old history or invent a current profile",async()=>{
 let count=0;const c=client(url=>{count++;return url.includes("/price/")?response({},404):response({status:"UNKNOWN"},409)});
 assert.deepEqual(await c.profileLatest("price",tag),{state:"NOT_FOUND"});
 assert.deepEqual(await c.profileLatest("market",tag),{state:"SOURCE_UNAVAILABLE"});assert.equal(count,2);
});
test("request path, bearer mode, wrong/missing view and stale binding are refused",async()=>{
 let calls=0;const c=client(()=>{calls++;return response(body())});
 for(const kind of ["../jobs","BRAND","__proto__","unknown"])assert.equal((await c.profileLatest(kind,tag)).state,"INVALID_REQUEST");
 for(const version of [0,-1,1.5,Number.MAX_SAFE_INTEGER+1])assert.equal((await c.profileVersion("brand",version,tag)).state,"INVALID_REQUEST");
 assert.equal((await c.profileLatest("brand",other)).state,"AUTH_REQUIRED");assert.equal((await c.profileLatest("brand")).state,"AUTH_REQUIRED");
 const b=createCustomerClient({origin,getSessionToken:()=>"fixture-bearer-token",fetchImpl:()=>{calls++;return response(body())}});
 assert.equal((await b.profileLatest("brand",tag)).state,"AUTH_REQUIRED");assert.equal(calls,0);
 let checks=0;const stale=client(()=>response(body()),{verify:()=>++checks===1});
 assert.equal((await stale.profileLatest("brand",tag)).state,"AUTH_REQUIRED");
 assert.equal((await client(()=>response(body(),200,other)).profileLatest("brand",tag)).state,"AUTH_REQUIRED");
});
test("strict current projection rejects unknown, invalid or unverified fields and wrong kind/version",async()=>{
 assert.deepEqual(PROFILE_KINDS,["product","brand","market","price","goal"]);
 for(const x of [
   {...body(),tenant:"other"},body("brand",{name:"Example",plan:"pro"}),body("brand",{name:"secret example"}),
   body("brand",{name:"https://evil.invalid"}),body("brand",{name:"x@example.invalid"}),body("brand",{logo_ref:"https://evil.invalid"}),
   body("brand",{name:""}),body("brand",{primary_color:"red"}),{...body(),payload_sha256:"not-hash"},
   {...body(),source_key:"api_key"},body("price",{price_cents:-1,currency:"EUR"}),body("product",{age_min:15,age_max:10})
 ])assert.equal(projectCustomerProfile(x.kind,x),null);
 assert.equal(projectCustomerProfile("brand",body(),2),null);
 assert.equal(projectCustomerProfile("product",body()),null);
 assert.deepEqual(projectCustomerProfile("price",body("price",{price_cents:0,currency:"EUR",interval:"monthly"})).payload,{price_cents:0,currency:"EUR",interval:"monthly"});
 assert.equal((await client(()=>response(body(),200,tag,"public")).profileLatest("brand",tag)).state,"UNVERIFIED");
 assert.equal((await client(()=>response(body("brand",{name:"OK",plan:"demo"}))).profileLatest("brand",tag)).state,"UNVERIFIED");
});
test("duplicate JSON keys, malformed content and exact explicit version mismatches fail closed",async()=>{
 const duplicate='{"kind":"brand","version":3,"source_key":"fixture-approved","payload":{"name":"X","name":"Y"},"payload_sha256":"'+hash+'","valid_until":2000000000}';
 const c=client(()=>new Response(duplicate,{headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-SMARTON-Session-View":tag}}));
 assert.equal((await c.profileLatest("brand",tag)).state,"UNAVAILABLE");
 assert.equal((await client(()=>response(body())).profileVersion("brand",2,tag)).state,"UNVERIFIED");
});
