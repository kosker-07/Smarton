const gmDraftChoices=Object.freeze({channel:["website","organic_search","email","organic_social","app_store","research","analytics"],proposed_work:["research","draft_content","improve_measurement","review_experiment","review_existing_asset"],metric:["sessions","qualified_leads","conversion_rate","engagement_rate","organic_visibility","retention","not_available"],horizon:["next_7_days","next_30_days","next_90_days"],priority:["high","medium","low"]});
const draftUnsafe=/(<|>|https?:\/\/|www\.|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|(?:sk|bearer)[ _-][A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{12,}|[0-9]{7,}|[a-f0-9]{20,}|[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/i;
const gmDraftLoc=(v,n)=>exact(v,["tr","en"])&&Object.values(v).every(x=>typeof x==="string"&&[...x].length>=1&&[...x].length<=n&&x===x.trim()&&x===x.normalize("NFC")&&!draftUnsafe.test(x)&&!/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}]/u.test(x));
export const STRATEGY_REQUEST_STATES=Object.freeze(["NONE","QUEUED","WORKING","REVIEW","READY","EXPIRED","RIGHT_ENDED","FAILED","UNKNOWN","CHECK_REQUIRED"]);
export function projectGMCustomerDraft(v){
 if(!exact(v,["kind","strategy","generationAuthorized","executionAuthorized"])||v.kind!=="GM_FINAL_DRAFT"||v.generationAuthorized!==false||v.executionAuthorized!==false)return null;
 const s=v.strategy,keys=Object.keys(gmDraftChoices);
 if(!exact(s,["objective","recommendations","limitations"])||!gmDraftLoc(s.objective,280)||!Array.isArray(s.recommendations)||s.recommendations.length<1||s.recommendations.length>6||!Array.isArray(s.limitations)||s.limitations.length<1||s.limitations.length>4||!s.limitations.every(x=>gmDraftLoc(x,240)))return null;
 for(const r of s.recommendations)if(!exact(r,["title","rationale",...keys])||!gmDraftLoc(r.title,120)||!gmDraftLoc(r.rationale,480)||!keys.every(k=>gmDraftChoices[k].includes(r[k])))return null;
 return v;
}
export const SOURCE_STATUS_KEYS=Object.freeze(["ga4","firebase","google_play","app_store","apple_ads","meta"]);
export function projectSourceStatus(v){
  if(!exact(v,["sources","readOnly","providerRequestMade"])||v.readOnly!==true||v.providerRequestMade!==false||!exact(v.sources,SOURCE_STATUS_KEYS))return null;
  const rows={};
  for(const key of SOURCE_STATUS_KEYS){
    const row=v.sources[key];
    if(!exact(row,["state","asOf"]))return null;
    if(row.state==="NOT_VERIFIED"&&row.asOf===null)rows[key]=Object.freeze({state:row.state,asOf:null});
    else if(row.state==="OBSERVED"&&Number.isSafeInteger(row.asOf)&&row.asOf>0&&row.asOf<=253402300799&&["ga4","firebase","google_play","apple_ads"].includes(key))rows[key]=Object.freeze({state:row.state,asOf:row.asOf});
    else return null;
  }
  if(rows.ga4.state!==rows.firebase.state||rows.ga4.asOf!==rows.firebase.asOf)return null;
  return Object.freeze({sources:Object.freeze(rows),readOnly:true,providerRequestMade:false});
}
// Production-intended customer transport, no mock data and no login provider.
// The trusted composition supplies an in-memory verified-session token source.
const VIEW_TAG=/^[a-f0-9]{64}$/;
const TOKEN=/^[A-Za-z0-9._~+/=-]{16,512}$/;
const SNAPSHOT_NAME=/^[^/?#%\\\u0000-\u001f\u007f-\u009f]{1,128}$/u;
const KEY=/^[A-Za-z0-9_-]{1,64}$/;
const MAX_BYTES=64*1024;
const exact=(obj, fields)=>obj!==null&&typeof obj==="object"&&!Array.isArray(obj)&&
  Object.keys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k));

export const QUEUE_KEYS=Object.freeze(["planned","running","review_pending","accepted","retry_wait","failed","unknown_external"]);
export const validQueueCounts=counts=>exact(counts,QUEUE_KEYS)&&QUEUE_KEYS.every(key=>
  Number.isSafeInteger(counts[key])&&counts[key]>=0&&!Object.is(counts[key],-0));

export const BUDGET_KINDS=Object.freeze(["operating","ads"]);
export const BUDGET_CURRENCIES=Object.freeze(["USD","EUR","TRY","GBP","AED"]);
export const BUDGET_AMOUNT_KEYS=Object.freeze(["capMinor","heldMinor","settledMinor","unknownHeldMinor","unknownHoldCount","availableMinor"]);
const budgetScopeKeys=["kind","periodStart","currency"];
export const validBudgetScope=scope=>exact(scope,budgetScopeKeys)&&BUDGET_KINDS.includes(scope.kind)&&
  typeof scope.periodStart==="string"&&/^[2-9][0-9]{3}-(?:0[1-9]|1[0-2])-01$/.test(scope.periodStart)&&
  BUDGET_CURRENCIES.includes(scope.currency);
export function projectBudgetReport(scope,value){
  if(!validBudgetScope(scope)||!exact(value,["schemaVersion","unit",...budgetScopeKeys,...BUDGET_AMOUNT_KEYS])||
    value.schemaVersion!==1||value.unit!=="minor_currency_unit"||!budgetScopeKeys.every(k=>value[k]===scope[k])||
    !BUDGET_AMOUNT_KEYS.every(k=>Number.isSafeInteger(value[k])&&value[k]>=0&&!Object.is(value[k],-0)))return null;
  const {capMinor,heldMinor,settledMinor,unknownHeldMinor,unknownHoldCount,availableMinor}=value;
  if(BigInt(heldMinor)+BigInt(settledMinor)+BigInt(availableMinor)!==BigInt(capMinor)||
     unknownHeldMinor>heldMinor||(unknownHeldMinor===0)!==(unknownHoldCount===0)||unknownHoldCount>unknownHeldMinor)return null;
  return Object.freeze({...value});
}

// The profile service accepts only an approved, typed public-marketing projection.
// Exact committed GA4 observation projection; missing is never numeric zero.
export function projectGA4Observation(value,now=Math.floor(Date.now()/1000)){
  if(!exact(value,["source","metric","day","asOf","sessions"])||value.source!=="ga4_firebase"||value.metric!=="sessions"||
    typeof value.day!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(value.day)||!Number.isSafeInteger(value.asOf)||
    value.asOf<1||value.asOf>253402300799||!Number.isSafeInteger(now)||value.asOf>now||value.asOf<now-172800||
    !Number.isSafeInteger(value.sessions)||value.sessions<0||Object.is(value.sessions,-0))return null;
  const day=new Date(value.day+"T00:00:00.000Z");
  if(!Number.isFinite(day.getTime())||day.toISOString().slice(0,10)!==value.day)return null;
  // The server has already validated the preceding completed property-local
  // reporting day. Never infer a viewer-local day from the observation time.
  return Object.freeze({source:value.source,metric:value.metric,day:value.day,asOf:value.asOf,sessions:value.sessions});
}
export const GA4_REPORT_KINDS=Object.freeze(["overview","channels","daily"]);
export const GA4_CHANNELS=Object.freeze(["Direct","Organic Search","Paid Search","Organic Social","Paid Social","Referral","Email","Display","Organic Video","Paid Video","Affiliates","Audio","SMS","Mobile Push Notifications","Organic Shopping","Paid Shopping","Cross-network","Paid Other","Unassigned"]);
export const GA4_REPORT_METRICS=Object.freeze(["sessions","engagedSessions","activeUsers","keyEventsMicros"]);
export function projectGA4Report(kind,value,now=Math.floor(Date.now()/1000)){
 if(!GA4_REPORT_KINDS.includes(kind)||!exact(value,["schemaVersion","report","current","previous","quality","asOf","currentStart","currentEnd","previousStart","previousEnd","receiptSha"])||value.schemaVersion!==1||value.report!==kind||value.quality!=="observed_not_final"||typeof value.receiptSha!=="string"||!VIEW_TAG.test(value.receiptSha)||!Number.isSafeInteger(value.asOf)||value.asOf<1||value.asOf>253402300799||!Number.isSafeInteger(now)||value.asOf>now||value.asOf<now-172800)return null;
 function day(s){if(typeof s!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(s))return NaN;const d=new Date(s+"T00:00:00.000Z");return Number.isFinite(d.getTime())&&d.toISOString().slice(0,10)===s?d.getTime():NaN;}
 const ds=Object.fromEntries(["currentStart","currentEnd","previousStart","previousEnd"].map(k=>[k,day(value[k])]));const D=86400000;
 if(ds.currentEnd-ds.currentStart!==6*D||ds.previousEnd-ds.previousStart!==6*D||ds.currentStart-ds.previousEnd!==D)return null;
 const projected={};for(const period of ["current","previous"]){const rows=value[period],seen=new Set();
  if(!Array.isArray(rows)||rows.length<1||rows.length>32||(kind==="overview"&&rows.length!==1)||(kind==="daily"&&rows.length!==7))return null;
  const copy=[];for(const row of rows){if(!exact(row,["group",...GA4_REPORT_METRICS])||typeof row.group!=="string"||seen.has(row.group)||!GA4_REPORT_METRICS.every(k=>Number.isSafeInteger(row[k])&&row[k]>=0&&!Object.is(row[k],-0))||row.engagedSessions>row.sessions||(row.sessions>0&&row.sessions<20)||(row.activeUsers>0&&row.activeUsers<20)||(row.sessions===0&&GA4_REPORT_METRICS.some(k=>row[k]!==0)))return null;
   if(kind==="overview"&&row.group!=="all"||kind==="channels"&&!GA4_CHANNELS.includes(row.group)||kind==="daily"&&!(day(row.group)>=ds[period+"Start"]&&day(row.group)<=ds[period+"End"]))return null;
   seen.add(row.group);copy.push(Object.freeze({...row}));}
  projected[period]=Object.freeze(copy);}
 return Object.freeze({...value,...projected});
}
export const GM_EVIDENCE_KEYS=Object.freeze(["versioned_brand_facts","approved_goals_caps","A01_competitor_profile","A02_market_matrix","A13_attribution_evidence","A14_performance_report"]);
export function projectGMReadiness(value){
 if(!exact(value,["kind","inputs","allEvidenceReady","generationAuthorized"])||value.kind!=="GM_EVIDENCE_READINESS"||
    !exact(value.inputs,GM_EVIDENCE_KEYS)||!GM_EVIDENCE_KEYS.every(k=>["READY","MISSING","EXPIRED"].includes(value.inputs[k]))||
    typeof value.allEvidenceReady!=="boolean"||value.allEvidenceReady!==GM_EVIDENCE_KEYS.every(k=>value.inputs[k]==="READY")||
    value.generationAuthorized!==false)return null;
 return Object.freeze({...value,inputs:Object.freeze(Object.fromEntries(GM_EVIDENCE_KEYS.map(k=>[k,value.inputs[k]])))});
}
export const GM_FINAL_STATES=Object.freeze(["NOT_AVAILABLE","REQUEST_PENDING","REVIEW_REQUIRED","ACCEPTED_CURRENT","ACCEPTED_STALE","ACCEPTED_SHOWN"]);
export function projectGMFinalStatus(v){
 if(!exact(v,["kind","state","generationAuthorized","executionAuthorized"])||v.kind!=="GM_FINAL_STATUS"||!GM_FINAL_STATES.includes(v.state)||v.generationAuthorized!==false||v.executionAuthorized!==false)return null;
 return Object.freeze({...v});
}
export const A13_ACTIONS=Object.freeze(["draft_attribution_evidence","read_authorized_aggregate"]);
export function projectA13Analysis(value){
 if(!exact(value,["kind","source","actionCodes","modelConfidence","evidenceCount","reviewState","finalStrategy"])||
    value.kind!=="A13_ANALYSIS_DRAFT"||value.source!=="OPENAI_GPT"||value.finalStrategy!==false||
    !["REVIEW_PENDING","ACCEPTED"].includes(value.reviewState)||!Array.isArray(value.actionCodes)||
    value.actionCodes.length>2||value.actionCodes.some(code=>!A13_ACTIONS.includes(code))||
    new Set(value.actionCodes).size!==value.actionCodes.length||
    typeof value.modelConfidence!=="number"||!Number.isFinite(value.modelConfidence)||value.modelConfidence<0||value.modelConfidence>1||
    value.evidenceCount!==3)return null;
 return Object.freeze({...value,actionCodes:Object.freeze([...value.actionCodes])});
}
export const PROFILE_KINDS=Object.freeze(["product","brand","market","price","goal"]);
const PROFILE_FIELDS=Object.freeze({
  product:["title","description","price_cents","currency","age_min","age_max"],
  brand:["name","slogan","logo_ref","primary_color"],
  market:["region","language","segment","size"],
  price:["price_cents","currency","denominator","interval"],
  goal:["registrations","completions","subscribers","retention"]
});
const PROFILE_INTEGERS=new Set(["price_cents","size","registrations","completions","subscribers","age_min","age_max"]);
const PROFILE_WORDS=Object.freeze({language:["TR","EN","AR","RU","UK"],segment:["parents","families","educators","schools","general"],denominator:["account","subscription","family","unit"],interval:["once","monthly","annual","weekly"]});
function validProfileValue(field,value){
  if(PROFILE_INTEGERS.has(field))return Number.isSafeInteger(value)&&value>=0&&!Object.is(value,-0)&&
    (!["age_min","age_max"].includes(field)||value<=18);
  if(field==="retention")return typeof value==="number"&&Number.isFinite(value)&&value>=0&&value<=100&&!Object.is(value,-0);
  if(typeof value!=="string"||!value.trim()||/[\x00-\x1f\x7f-\x9f]/u.test(value))return false;
  if(Object.hasOwn(PROFILE_WORDS,field))return PROFILE_WORDS[field].includes(value);
  if(field==="currency")return /^[A-Z]{3}$/.test(value);
  if(field==="region")return /^(?:[A-Z]{2}|GLOBAL)$/.test(value);
  if(field==="logo_ref")return /^ref-[a-f0-9]{32}$/.test(value);
  if(field==="primary_color")return /^#[a-fA-F0-9]{6}$/.test(value);
  if(["title","description","name","slogan"].includes(field))return Array.from(value).length<=(field==="description"?500:120)&&
    !/(password|credential|api[ _-]?key|access[ _-]?token|secret|date[ _-]?of[ _-]?birth|born[ ]|birthdate|passport|kimlik|doğum tarihi|[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+|https?:\/\/|[0-9][0-9 ()+.-]{8,}[0-9])/iu.test(value);
  return false;
}
export function projectCustomerProfile(kind,value,version=null){
  if(!PROFILE_KINDS.includes(kind)||!exact(value,["kind","version","source_key","payload","payload_sha256","valid_until"])||
    value.kind!==kind||!Number.isSafeInteger(value.version)||value.version<1||
    (version!==null&&value.version!==version)||!Number.isSafeInteger(value.valid_until)||value.valid_until<1||
    typeof value.source_key!=="string"||!/^([A-Za-z0-9][A-Za-z0-9_-]{0,95})$/.test(value.source_key)||
    /(?:secret|password|credential|token|api[_-]?key)/i.test(value.source_key)||
    typeof value.payload_sha256!=="string"||!VIEW_TAG.test(value.payload_sha256)||
    value.payload===null||typeof value.payload!=="object"||Array.isArray(value.payload))return null;
  const keys=Object.keys(value.payload);
  if(!keys.length||keys.length>PROFILE_FIELDS[kind].length||keys.some(k=>!PROFILE_FIELDS[kind].includes(k)||!validProfileValue(k,value.payload[k]))||
    (Object.hasOwn(value.payload,"age_min")&&Object.hasOwn(value.payload,"age_max")&&value.payload.age_min>value.payload.age_max))return null;
  // Never infer plan/subscription/connectivity status or render unapproved fields.
  return Object.freeze({kind,version:value.version,sourceKey:value.source_key,payloadSha256:value.payload_sha256,
    validUntil:value.valid_until,payload:Object.freeze(Object.fromEntries(keys.map(k=>[k,value.payload[k]])))});
}

export const validProviderKeyStatus=value=>exact(value,["state","deliveryAuthorized","configured","monthlyCapMinor"])&&
  value.state==="AVAILABLE"&&value.deliveryAuthorized===true&&typeof value.configured==="boolean"&&
  (value.monthlyCapMinor===null||(Number.isSafeInteger(value.monthlyCapMinor)&&value.monthlyCapMinor>0));
export function parseUsdCap(raw){
  if(typeof raw!=="string"||!/^\d{1,14}(?:[.,]\d{1,2})?$/.test(raw))return null;
  const [whole,fraction=""]=raw.replace(",",".").split(".");
  const amount=BigInt(whole)*100n+BigInt(fraction.padEnd(2,"0"));
  return amount>0n&&amount<=BigInt(Number.MAX_SAFE_INTEGER)?Number(amount):null;
}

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
function validateTransport(origin,fetchImpl,timeoutMs){
 const url=new URL(origin);
 if(url.protocol!=="https:"||url.origin!==origin||url.username||url.password||
    typeof fetchImpl!=="function"||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000)
    throw new TypeError("invalid customer client");
 if(globalThis.location?.origin&&globalThis.location.origin!==origin)throw new TypeError("cross-origin client");
}
export function createCookieSession({origin,fetchImpl=globalThis.fetch,timeoutMs=8000}){
 validateTransport(origin,fetchImpl,timeoutMs);
 let current=null, pending=null,generation=0,loginAvailable=false;
 async function sessionRequest(path,method,tag=null){
   const c=new AbortController(),timer=setTimeout(()=>c.abort(),timeoutMs);
   try{
     const headers={Accept:"application/json"};
     if(method==="POST"){headers["X-SMARTON-CSRF"]="1";if(tag)headers["X-SMARTON-Session-View"]=tag;}
     const response=await bounded(fetchImpl(origin+path,{method,headers,cache:"no-store",mode:"same-origin",
       credentials:"same-origin",redirect:"error",signal:c.signal}),c.signal);
     const value=await bounded(jsonBounded(response),c.signal);
     if(path.endsWith("/status")){
       if(response.status===401&&exact(value,["authenticated"])&&value.authenticated===false)return null;
       if(response.status===200&&exact(value,["authenticated","viewTag"])&&value.authenticated===true&&
          typeof value.viewTag==="string"&&VIEW_TAG.test(value.viewTag))return value.viewTag;
     }else if(response.status===200&&exact(value,["authenticated"])&&value.authenticated===false)return true;
     throw new Error("session_unverified");
   }finally{clearTimeout(timer);}
 }
 const readStatus=()=>sessionRequest("/v1/session/status","GET");
 const checkLogin=async()=>{
   const c=new AbortController(),timer=setTimeout(()=>c.abort(),timeoutMs);
   try{
     const response=await bounded(fetchImpl(origin+"/login/status",{method:"GET",headers:{Accept:"application/json"},
       cache:"no-store",mode:"same-origin",credentials:"same-origin",redirect:"error",signal:c.signal}),c.signal);
     if(response.status!==200)return false;
     const value=await bounded(jsonBounded(response),c.signal);
     return exact(value,["available"])&&value.available===true;
   }catch{return false;}finally{clearTimeout(timer);}
 };
 return Object.freeze({
   mode:"cookie",
   getAccount:async()=>{
     const ticket=++generation;current=null;loginAvailable=false;const tag=await readStatus();
     if(ticket!==generation)throw new Error("stale_status");
     // Pending logout never silently adopts another tab's account.
     if(pending!==null&&tag!==null)throw new Error("logout_pending");
     current=tag;
     if(tag===null&&pending===null){const available=await checkLogin();if(ticket!==generation)throw new Error("stale_status");loginAvailable=available;}
     return tag===null?null:Object.freeze({verified:true,verifiedSession:true});
   },
   get canSignIn(){return loginAvailable&&pending===null&&current===null;},
   signIn:()=>{if(!loginAvailable||pending!==null||current!==null||globalThis.location?.origin!==origin)return false;
     loginAvailable=false;globalThis.location.assign(origin+"/login");return true;},
   getViewTag:()=>current,
   verifyViewTag:async tag=>typeof tag==="string"&&VIEW_TAG.test(tag)&&current===tag&&
       pending===null&&await readStatus()===tag&&current===tag&&pending===null,
   signOut:async()=>{
     generation++;loginAvailable=false;
     if(pending===null)pending=current;
     current=null;
     if(pending===null)return false;
     const ack=await sessionRequest("/v1/session/logout","POST",pending);
     if(ack!==true)return false;
     if(await readStatus()!==null)return false;
     pending=null;return true;
   },
   subscribe:listener=>{
     const refresh=()=>listener({});
     const visible=()=>{if(globalThis.document?.visibilityState==="visible")refresh();};
     globalThis.addEventListener?.("focus",refresh);
     globalThis.addEventListener?.("pageshow",refresh);
     globalThis.document?.addEventListener("visibilitychange",visible);
     return ()=>{globalThis.removeEventListener?.("focus",refresh);globalThis.removeEventListener?.("pageshow",refresh);
       globalThis.document?.removeEventListener("visibilitychange",visible);};
   }
 });
}
export function createCustomerClient({origin,getSessionToken,cookieSession=null,fetchImpl=globalThis.fetch,timeoutMs=8000}){
  validateTransport(origin,fetchImpl,timeoutMs);
  const cookie=cookieSession?.mode==="cookie"&&typeof cookieSession.getViewTag==="function"&&typeof cookieSession.verifyViewTag==="function";
  if((cookie&&getSessionToken!==undefined)||(!cookie&&typeof getSessionToken!=="function"))throw new TypeError("invalid session mode");
  const getBinding=cookie?()=>cookieSession.getViewTag():getSessionToken;
  const bindingCurrent=async binding=>cookie?cookieSession.verifyViewTag(binding):(await getSessionToken())===binding;

  async function request(path,{method="GET",auth=true,body=null,project,expectedBinding,requireNoStore=false,requestKey=null}={}){
    const write=method==="POST";
    let token;
    let sent=false;
    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),timeoutMs);
    try{
      if(auth){
        token=await bounded(Promise.resolve().then(getBinding),controller.signal);
        if(typeof token!=="string"||!(cookie?VIEW_TAG:TOKEN).test(token)||(expectedBinding!==undefined&&token!==expectedBinding))return result("AUTH_REQUIRED");
        if(cookie&&!await bounded(bindingCurrent(token),controller.signal))return result("AUTH_REQUIRED");
      }
    const headers={Accept:"application/json"};
    if(auth){if(cookie)headers["X-SMARTON-Session-View"]=token;else headers.Authorization="Bearer "+token;}
    if(write&&cookie)headers["X-SMARTON-CSRF"]="1";
    if(requestKey!==null)headers["X-SMARTON-Request-Key"]=requestKey;
    if(write&&requestKey===null)headers["Content-Type"]="application/json";
      // Path is constructed internally only; do not accept arbitrary URLs.
      sent=true;
      const response=await bounded(fetchImpl(origin+path,{method,headers,body,
        cache:"no-store",mode:"same-origin",credentials:cookie?"same-origin":"omit",redirect:"error",
        signal:controller.signal}),controller.signal);
      if(requireNoStore&&response.headers.get("cache-control")!=="no-store"){
        if(response.body)void response.body.cancel().catch(()=>{});
        return result(write?"UNKNOWN_EXTERNAL":"UNVERIFIED");
      }
      if(!response.ok){
        // Late auth/duplicate failures also belong to the old session.
        if(response.body)void response.body.cancel().catch(()=>{});
        if(auth && !await bounded(bindingCurrent(token),controller.signal))
          return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
        if(auth&&cookie&&response.headers.get("x-smarton-session-view")!==token)return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
        // Only the narrow request has a definite "one is open or the daily number is reached".
        if(requestKey!==null&&response.status===429)return result("LIMITED");
        return result(statusFor(response.status,write));
      }
      const value=await bounded(jsonBounded(response),controller.signal);
      if(auth && !await bounded(bindingCurrent(token),controller.signal))
        return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
      if(auth&&cookie&&response.headers.get("x-smarton-session-view")!==token)return result(write?"UNKNOWN_EXTERNAL":"AUTH_REQUIRED");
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
    queueStatus:(expectedBinding)=>request("/v1/jobs/status",{expectedBinding,
      project:(v,status)=>status===200&&exact(v,["counts"])&&validQueueCounts(v.counts)
        ?{state:"AVAILABLE",counts:Object.freeze(Object.fromEntries(QUEUE_KEYS.map(k=>[k,v.counts[k]])))}:null}),
    sourceStatus:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/customer/connections/status",{expectedBinding,requireNoStore:true,project:(v,status)=>{
        const sourceStatus=status===200?projectSourceStatus(v):null;
        return sourceStatus?{state:"AVAILABLE",sourceStatus}:null;
      }});
    },
    gmCustomerDraft:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/customer/strategy/approved-draft",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const draft=status===200?projectGMCustomerDraft(value):null;
        return draft?{state:"AVAILABLE",draft}:null;
      }});
    },
    gmFinalStatus:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/customer/strategy/final-status",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const finalStatus=status===200?projectGMFinalStatus(value):null;
        return finalStatus?{state:"AVAILABLE",finalStatus}:null;
      }});
    },
    gmReadiness:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/observations/gm/readiness",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const readiness=status===200?projectGMReadiness(value):null;
        return readiness?{state:"AVAILABLE",readiness}:null;
      }});
    },
    a13Latest:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/observations/a13/latest",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const analysis=status===200?projectA13Analysis(value):null;
        return analysis?{state:"AVAILABLE",analysis}:null;
      }});
    },
    ga4Report:(kind,expectedBinding)=>{
      if(!GA4_REPORT_KINDS.includes(kind))return Promise.resolve(result("INVALID_REQUEST"));
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/observations/ga4/reports/"+kind,{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const report=status===200?projectGA4Report(kind,value):null;
        return report?{state:"AVAILABLE",report}:null;
      }});
    },
    ga4Latest:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/observations/ga4/latest",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const observation=status===200?projectGA4Observation(value):null;
        return observation?{state:"AVAILABLE",observation}:null;
      }});
    },
    profileLatest:(kind,expectedBinding)=>{
      if(!PROFILE_KINDS.includes(kind))return Promise.resolve(result("INVALID_REQUEST"));
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/profiles/"+kind+"/latest",{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const profile=status===200?projectCustomerProfile(kind,value):null;
        return profile?{state:"AVAILABLE",profile}:null;
      }});
    },
    profileVersion:(kind,version,expectedBinding)=>{
      if(!PROFILE_KINDS.includes(kind)||!Number.isSafeInteger(version)||version<1)return Promise.resolve(result("INVALID_REQUEST"));
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/profiles/"+kind+"/versions/"+version,{expectedBinding,requireNoStore:true,project:(value,status)=>{
        const profile=status===200?projectCustomerProfile(kind,value,version):null;
        return profile?{state:"AVAILABLE",profile}:null;
      }});
    },
    // Key management is cookie/verified view-tag only, never bearer and
    // never returns or stores the submitted credential. Callers must clear
    // password inputs before invoking this method.
    providerKeyStatus:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))
        return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/admin/provider-key/status",{expectedBinding,project:(v,status)=>{
        if(status!==200||!exact(v,["deliveryAuthorized","configured","monthlyCapMinor"]))return null;
        const projected={state:"AVAILABLE",deliveryAuthorized:v.deliveryAuthorized,configured:v.configured,monthlyCapMinor:v.monthlyCapMinor};
        return validProviderKeyStatus(projected)?projected:null;
      }});
    },
    rotateProviderKey:(apiKey,monthlyCapMinor,expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding)||
        typeof apiKey!=="string"||!/^sk-[A-Za-z0-9_-]{17,509}$/.test(apiKey)||
        !(monthlyCapMinor===null||(Number.isSafeInteger(monthlyCapMinor)&&monthlyCapMinor>0)))
        return Promise.resolve(result("INVALID_REQUEST"));
      return request("/v1/admin/provider-key/rotate",{method:"POST",expectedBinding,
        body:JSON.stringify({apiKey,monthlyCapMinor}),project:(v,status)=>
        status===200&&exact(v,["configured"])&&v.configured===true?{state:"CONFIGURED"}:null});
    },
    setProviderCap:(monthlyCapMinor,expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding)||
        !(monthlyCapMinor===null||(Number.isSafeInteger(monthlyCapMinor)&&monthlyCapMinor>0)))
        return Promise.resolve(result("INVALID_REQUEST"));
      return request("/v1/admin/provider-key/cap",{method:"POST",expectedBinding,
        body:JSON.stringify({monthlyCapMinor}),project:(v,status)=>
        status===200&&exact(v,["configured"])&&v.configured===true?{state:"CONFIGURED"}:null});
    },
    revokeProviderKey:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))return Promise.resolve(result("INVALID_REQUEST"));
      return request("/v1/admin/provider-key/revoke",{method:"POST",expectedBinding,body:"{}",
        project:(v,status)=>status===200&&exact(v,["configured"])&&v.configured===false?{state:"REVOKED"}:null});
    },
    budgetReport:(scope,expectedBinding)=>{
      if(!validBudgetScope(scope))return Promise.resolve(result("INVALID_REQUEST"));
      // Copy validated primitives before awaiting network, so mutable input
      // cannot change expected scope after the request was constructed.
      const selected=Object.freeze({kind:scope.kind,periodStart:scope.periodStart,currency:scope.currency});
      return request("/v1/budgets/"+selected.kind+"/"+selected.periodStart+"/"+selected.currency,{
        expectedBinding,project:(value,status)=>{
          const report=status===200?projectBudgetReport(selected,value):null;
          return report?{state:"AVAILABLE",report}:null;
        }});
    },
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
    askForStrategyDraft:(requestKey,expectedBinding)=>{
      if(typeof requestKey!=="string"||!/^[a-f0-9]{48}$/.test(requestKey))return Promise.resolve(result("INVALID_REQUEST"));
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/customer/strategy/request",{method:"POST",expectedBinding,requireNoStore:true,requestKey,
        project:(v,status)=>status===202&&exact(v,["status"])&&v.status==="QUEUED"?{state:"QUEUED"}:null});
    },
    strategyRequestState:(expectedBinding)=>{
      if(!cookie||typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding))return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/customer/strategy/request-status",{expectedBinding,requireNoStore:true,
        project:(v,status)=>status===200&&exact(v,["state"])&&STRATEGY_REQUEST_STATES.includes(v.state)?{state:"AVAILABLE",request:v.state}:null});
    },
    requestStrategyDraft:(requestKey,expectedBinding)=>{
      if(typeof requestKey!=="string"||!KEY.test(requestKey))return Promise.resolve(result("INVALID_REQUEST"));
      if(cookie&&(typeof expectedBinding!=="string"||!VIEW_TAG.test(expectedBinding)))return Promise.resolve(result("AUTH_REQUIRED"));
      return request("/v1/jobs",{method:"POST",expectedBinding,requireNoStore:cookie,body:JSON.stringify({kind:"strategy_draft",request_key:requestKey}),
        project:(v,status)=>status===202&&exact(v,["status"])&&v.status==="QUEUED"?{state:"QUEUED"}:null});
    }
  });
}
