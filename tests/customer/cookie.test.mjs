import test from "node:test";
import assert from "node:assert/strict";
import {createCookieSession,createCustomerClient} from "../../web/customer/api.mjs";
const origin="https://customer.example.invalid",A="a".repeat(64),B="b".repeat(64);
const response=(status,value,extra={})=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json",...extra}});
function fixture(){
 let tag=A,logoutFail=false,protectedCall=null,logoutHold=null;
 const calls=[];
 const fetchImpl=async(url,opt)=>{
  calls.push({url,opt});assert.equal(opt.credentials,"same-origin");assert.equal(opt.mode,"same-origin");
  assert.equal(opt.redirect,"error");assert.equal(opt.headers.Authorization,undefined);
  if(url.endsWith("/status"))return tag?response(200,{authenticated:true,viewTag:tag}):response(401,{authenticated:false});
  if(url.endsWith("/logout")){assert.equal(opt.headers["X-SMARTON-CSRF"],"1");
   if(logoutFail)return response(503,{});if(tag&&opt.headers["X-SMARTON-Session-View"]!==tag)return response(409,{});
   tag=null;if(logoutHold)await logoutHold();return response(200,{authenticated:false});}
  if(protectedCall)return protectedCall(url,opt);
  return response(200,{name:"x",version:1,total:9},{"X-SMARTON-Session-View":tag});
 };
 const session=createCookieSession({origin,fetchImpl});
 const client=createCustomerClient({origin,fetchImpl,cookieSession:session});
 return {session,client,calls,setTag:x=>{tag=x},setLogoutFail:x=>{logoutFail=x},protect:f=>{protectedCall=f},holdLogout:f=>{logoutHold=f}};
}
test("cookie mode no bearer and no invented name or snapshot",async()=>{
 const f=fixture();assert.deepEqual(await f.session.getAccount(),{verified:true,verifiedSession:true});
 assert.equal(f.session.getSessionToken,undefined);assert.equal(f.session.canSignIn,false);
 assert.equal((await f.client.snapshot("x",1)).state,"AVAILABLE");
 assert.equal(f.calls.find(x=>x.url.includes("/snapshots/")).opt.headers["X-SMARTON-Session-View"],A);
});
test("new cookie before request does not silently adopt another session",async()=>{
 const f=fixture();await f.session.getAccount();f.setTag(B);
 assert.equal((await f.client.snapshot("x",1)).state,"AUTH_REQUIRED");
 assert.equal(f.calls.some(x=>x.url.includes("/snapshots/")),false);
});
test("late authenticated A response discarded after authenticated B replaces cookie",async()=>{
 const f=fixture();await f.session.getAccount();
 let release,started;const wait=new Promise(r=>{started=r});
 f.protect(()=>{started();return new Promise(r=>{release=()=>r(response(200,{name:"x",version:1,total:9},{"X-SMARTON-Session-View":A}));});});
 const pending=f.client.snapshot("x",1);await wait;f.setTag(B);release();
 assert.equal((await pending).state,"AUTH_REQUIRED");
});
test("late write outcome with switched or missing response tag is uncertain",async()=>{
 for(const mismatch of ["switch","missing","wrong","late-conflict"]){
  const f=fixture();await f.session.getAccount();
  f.protect((_url,opt)=>{assert.equal(opt.headers["X-SMARTON-CSRF"],"1");
    if(mismatch==="switch")f.setTag(B);
    return response(mismatch==="late-conflict"?409:202,{status:"QUEUED"},mismatch==="missing"||mismatch==="late-conflict"?{"Cache-Control":"no-store"}:{"Cache-Control":"no-store","X-SMARTON-Session-View":mismatch==="wrong"?B:A});});
  assert.equal((await f.client.requestStrategyDraft("same-key",A)).state,"UNKNOWN_EXTERNAL");
 }
});
test("malformed status is not logout confirmation or authority",async()=>{
 for(const value of [{authenticated:true},{authenticated:true,viewTag:"foo"},{authenticated:true,viewTag:A,name:"fake"}]){
  const s=createCookieSession({origin,fetchImpl:async()=>response(200,value)});
  await assert.rejects(s.getAccount());assert.equal(s.getViewTag(),null);
 }
});
test("failed logout retries original tag and never revokes replacement session",async()=>{
 const f=fixture();await f.session.getAccount();f.setLogoutFail(true);
 await assert.rejects(f.session.signOut());f.setLogoutFail(false);f.setTag(B);
 await assert.rejects(f.session.signOut());await assert.rejects(f.session.getAccount());
 assert.equal(f.calls.filter(x=>x.url.endsWith("/logout")).every(x=>x.opt.headers["X-SMARTON-Session-View"]===A),true);
 f.setTag(null);assert.equal(await f.session.signOut(),true);assert.equal(await f.session.getAccount(),null);
});
test("confirmed logout then fresh status must show explicit absence",async()=>{
 const f=fixture();await f.session.getAccount();assert.equal(await f.session.signOut(),true);
 assert.equal(await f.session.getAccount(),null);assert.equal(f.session.getViewTag(),null);
});

test("old successful logout response does not confirm while replacement session authenticated",async()=>{
 const f=fixture();await f.session.getAccount();
 let release,started;const wait=new Promise(r=>{started=r});
 f.holdLogout(()=>{started();return new Promise(r=>{release=r});});
 const out=f.session.signOut();await wait;f.setTag(B);release();
 assert.equal(await out,false);await assert.rejects(f.session.getAccount());await assert.rejects(f.session.signOut());
 assert.equal(f.calls.filter(x=>x.url.endsWith("/logout")).every(x=>x.opt.headers["X-SMARTON-Session-View"]===A),true);
});

test("sign-in only becomes available after exact verified public readiness response",async()=>{
 for(const [status,value,enabled] of [[200,{available:true},true],[503,{},false],[200,{available:true,extra:1},false],[200,{available:false},false]]){
  const s=createCookieSession({origin,fetchImpl:async(url,opt)=>{
    assert.equal(opt.credentials,"same-origin");
    if(url.endsWith("/session/status"))return response(401,{authenticated:false});
    assert.equal(url,origin+"/login/status");return response(status,value);
  }});
  assert.equal(await s.getAccount(),null);assert.equal(s.canSignIn,enabled);
 }
});
test("strategy cookie admission requires exact binding and no-store, never retries",async()=>{
 const f=fixture();await f.session.getAccount();let writes=0;
 f.protect((url,opt)=>{assert.equal(url,origin+"/v1/jobs");writes++;assert.equal(opt.headers["X-SMARTON-Session-View"],A);return response(202,{status:"QUEUED"},{"X-SMARTON-Session-View":A,"Cache-Control":"no-store"});});
 assert.deepEqual(await f.client.requestStrategyDraft("opaque"),{state:"AUTH_REQUIRED"});
 assert.deepEqual(await f.client.requestStrategyDraft("opaque",B),{state:"AUTH_REQUIRED"});
 assert.equal(writes,0);
 assert.deepEqual(await f.client.requestStrategyDraft("opaque",A),{state:"QUEUED"});assert.equal(writes,1);
 f.protect(()=>{writes++;return response(409,{},{"X-SMARTON-Session-View":A,"Cache-Control":"no-store"});});
 assert.deepEqual(await f.client.requestStrategyDraft("opaque",A),{state:"EXISTING_REQUEST"});assert.equal(writes,2);
 f.protect(()=>{writes++;return response(403,{},{"X-SMARTON-Session-View":A,"Cache-Control":"no-store"});});
 assert.deepEqual(await f.client.requestStrategyDraft("opaque",A),{state:"DENIED"});assert.equal(writes,3);
 f.protect(()=>{writes++;return response(202,{status:"QUEUED"},{"X-SMARTON-Session-View":A});});
 assert.deepEqual(await f.client.requestStrategyDraft("opaque",A),{state:"UNKNOWN_EXTERNAL"});assert.equal(writes,4);
});
test("the narrow request sends one fresh key, no body, and never retries",async()=>{
 const f=fixture();await f.session.getAccount();let writes=0;const key="0123456789abcdef".repeat(3);const back={"X-SMARTON-Session-View":A,"Cache-Control":"no-store"};
 f.protect((url,opt)=>{assert.equal(url,origin+"/v1/customer/strategy/request");writes++;assert.equal(opt.method,"POST");assert.equal(opt.body,null);assert.equal(opt.headers["X-SMARTON-Request-Key"],key);assert.equal(opt.headers["X-SMARTON-CSRF"],"1");assert.equal("Content-Type" in opt.headers,false);return response(202,{status:"QUEUED"},back);});
 for(const [k,b,state] of [["short",A,"INVALID_REQUEST"],[key.toUpperCase(),A,"INVALID_REQUEST"],[key,undefined,"AUTH_REQUIRED"],[key,B,"AUTH_REQUIRED"]])assert.deepEqual(await f.client.askForStrategyDraft(k,b),{state});
 assert.equal(writes,0);assert.deepEqual(await f.client.askForStrategyDraft(key,A),{state:"QUEUED"});assert.equal(writes,1);
 for(const [status,state] of [[429,"LIMITED"],[409,"EXISTING_REQUEST"],[403,"DENIED"],[503,"UNKNOWN_EXTERNAL"]]){writes=0;f.protect(()=>{writes++;return response(status,{},back);});assert.deepEqual(await f.client.askForStrategyDraft(key,A),{state});assert.equal(writes,1);}
 f.protect(()=>response(429,{},back));assert.deepEqual(await f.client.requestStrategyDraft("opaque",A),{state:"UNKNOWN_EXTERNAL"});
});
