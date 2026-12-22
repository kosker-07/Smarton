// Production-intended customer transport, no mock data and no login provider.
// The trusted composition supplies an in-memory verified-session token source.
const TOKEN=/^[A-Za-z0-9._~+/=-]{16,512}$/;
const SNAPSHOT_NAME=/^[^/?#%\\\u0000-\u001f\u007f-\u009f]{1,128}$/u;
const KEY=/^[A-Za-z0-9_-]{1,64}$/;
const MAX_BYTES=64*1024;
const exact=(obj, fields)=>obj!==null&&typeof obj==="object"&&!Array.isArray(obj)&&
  Object.keys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k));

// JSON.parse alone accepts repeated object keys; scan the already syntactically
// valid bounded payload to reject duplicates, including escaped aliases.
function parseUnique(raw){
  const parsed=JSON.parse(raw);
  let i=0;
  function ws(){while(i<raw.length&&/\s/.test(raw[i]))i++;}
  function str(){
    const start=i++;
    while(i<raw.length){
      const ch=raw[i++];
      if(ch==="\\")i++;
      else if(ch==='"')return JSON.parse(raw.slice(start,i));
    }
    throw new Error("invalid_string");
  }
  function visit(depth){
    if(depth>32)throw new Error("json_depth");
    ws();
    const ch=raw[i];
    if(ch==="{"){
      i++;ws();
      const seen=new Set();
      if(raw[i]==="}"){i++;return;}
      while(true){
        ws();const key=str();if(seen.has(key))throw new Error("duplicate_key");seen.add(key);
        ws();i++;visit(depth+1);ws();
        if(raw[i++]==="}")return;
      }
    }
    if(ch==="["){
      i++;ws();if(raw[i]==="]"){i++;return;}
      while(true){visit(depth+1);ws();if(raw[i++]==="]")return;}
    }
    if(ch==='"'){str();return;}
    while(i<raw.length&&!/[\s,}\]]/.test(raw[i]))i++;
  }
  visit(0);ws();if(i!==raw.length)throw new Error("invalid_json");
  return parsed;
}
async function jsonBounded(response){
  const type=(response.headers.get("content-type")||"").split(";")[0].trim().toLowerCase();
  const size=response.headers.get("content-length");
  if(type!=="application/json"||(size!==null&&(!/^\d+$/.test(size)||Number(size)>MAX_BYTES))) throw new Error("bad_response");
  const reader=response.body?.getReader();
  if(!reader) throw new Error("missing_body");
  try{
    const decoder=new TextDecoder("utf-8",{fatal:true});
    let bytes=0, text="";
    while(true){
      const {value,done}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>MAX_BYTES)throw new Error("response_too_large");
      text+=decoder.decode(value,{stream:true});
    }
    text+=decoder.decode();
    return parseUnique(text);
  }catch(err){try{await reader.cancel()}catch{}throw err;}
  finally{reader.releaseLock();}
}
const result=state=>Object.freeze({state});
function bounded(promise,signal){
  if(signal.aborted)return Promise.reject(new Error("aborted"));
  return new Promise((resolve,reject)=>{
    const abort=()=>reject(new Error("aborted"));
    signal.addEventListener("abort",abort,{once:true});
    Promise.resolve(promise).then(resolve,reject).finally(()=>signal.removeEventListener("abort",abort));
  });
}
function statusFor(code,write){
  if(code===401)return "AUTH_REQUIRED";
  if(code===403)return "DENIED";
  if(code===404)return "NOT_FOUND";
  if(code===409)return write?"EXISTING_REQUEST":"SOURCE_UNAVAILABLE";
  if(code===400||code===405)return "INVALID_REQUEST";
  // An uncertain response to an admission request must never imply no commit.
  if(write)return "UNKNOWN_EXTERNAL";
  return "UNAVAILABLE";
}
export function createCustomerClient({origin,getSessionToken,fetchImpl=globalThis.fetch,timeoutMs=8000}){
  const url=new URL(origin);
  if(url.protocol!=="https:"||url.origin!==origin||url.username||url.password||
     typeof getSessionToken!=="function"||typeof fetchImpl!=="function"||
     !Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000) throw new TypeError("invalid customer client");
  if(globalThis.location?.origin&&globalThis.location.origin!==origin)throw new TypeError("cross-origin client");

  async function request(path,{method="GET",auth=true,body=null,project}={}){
    const write=method==="POST";
    let token;
    let sent=false;
    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),timeoutMs);
    try{
      if(auth){
        token=await bounded(Promise.resolve().then(getSessionToken),controller.signal);
        if(typeof token!=="string"||!TOKEN.test(token))return result("AUTH_REQUIRED");
      }
    const headers={Accept:"application/json"};
    if(auth)headers.Authorization="Bearer "+token;
    if(write)headers["Content-Type"]="application/json";
      // Path is constructed internally only; do not accept arbitrary URLs.
      sent=true;
      const response=await bounded(fetchImpl(origin+path,{method,headers,body,
        cache:"no-store",mode:"same-origin",credentials:"omit",redirect:"error",
        signal:controller.signal}),controller.signal);
      if(!response.ok){
        // Late auth/duplicate failures also belong to the old session.
        if(response.body)void response.body.cancel().catch(()=>{});
        if(auth && await bounded(Promise.resolve().then(getSessionToken),controller.signal)!==token)
          return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
        return result(statusFor(response.status,write));
      }
      const value=await bounded(jsonBounded(response),controller.signal);
      if(auth && await bounded(Promise.resolve().then(getSessionToken),controller.signal)!==token)
        return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
      const verified=project(value,response.status);
      if(!verified)return result(write?"UNKNOWN_EXTERNAL":"UNVERIFIED");
      return Object.freeze(verified);
    }catch{return result(write&&sent?"UNKNOWN_EXTERNAL":"UNAVAILABLE");}
    finally{clearTimeout(timer);}
  }

  return Object.freeze({
    health:()=>request("/health",{auth:false,project:(v,status)=>
      status===200&&exact(v,["status"])&&v.status==="OK"?{state:"HEALTHY"}:null}),
    readiness:()=>request("/ready",{auth:false,project:(v,status)=>
      status===200&&exact(v,["status"])&&v.status==="READY"?{state:"READY"}:null}),
    snapshot:(name,version)=>{
      if(typeof name!=="string"||!SNAPSHOT_NAME.test(name)||!name.trim()||
         !Number.isSafeInteger(version)||version<1||name==="."||name==="..")return Promise.resolve(result("INVALID_REQUEST"));
      let encoded;
      try{encoded=encodeURIComponent(name)}catch{return Promise.resolve(result("INVALID_REQUEST"));}
      return request("/v1/snapshots/"+encoded+"/versions/"+String(version),{
        project:(v,status)=>status===200&&exact(v,["name","version","total"])&&v.name===name&&
          v.version===version&&Number.isSafeInteger(v.total)
          // This API shape has no source/window. Preserve exact snapshot data
          // but do not surface it as a measured report or assign fake provenance.
          ?{state:"AVAILABLE",snapshot:Object.freeze({name:v.name,version:v.version,total:v.total}),
            report:Object.freeze({kind:"unknown",value:null})}:null});
    },
    // Caller must use the same key for resolving an uncertain/duplicate
    // admission. No automatic retries, key regeneration or external actions.
    requestStrategyDraft:(requestKey)=>{
      if(typeof requestKey!=="string"||!KEY.test(requestKey))return Promise.resolve(result("INVALID_REQUEST"));
      return request("/v1/jobs",{method:"POST",body:JSON.stringify({kind:"strategy_draft",request_key:requestKey}),
        project:(v,status)=>status===202&&exact(v,["status"])&&v.status==="QUEUED"?{state:"QUEUED"}:null});
    }
  });
}
