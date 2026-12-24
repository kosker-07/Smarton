import assert from "node:assert/strict";
import https from "node:https";
import {createHmac} from "node:crypto";
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,rmSync} from "node:fs";
import {spawn,execFileSync} from "node:child_process";
import {once} from "node:events";
import {join,resolve} from "node:path";
import {tmpdir} from "node:os";
const root=resolve("web/customer"), types={".html":"text/html",".mjs":"text/javascript",".css":"text/css"};
// Keep the fixture static allowlist aligned with the exact runtime STATIC_ASSETS.
const allowed=new Set(["index.html","panel.css","panel.mjs","main.mjs","locale.mjs","api.mjs",
 "strategy.mjs","gm-final-status.mjs","gm-customer-draft.mjs","gm-readiness.mjs",
 "a13.mjs","ga4.mjs","ga4-extended.mjs","profile.mjs"]);
const tlsDir=mkdtempSync(join(tmpdir(),"smarton-customer-tls-"));
execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-keyout",join(tlsDir,"key.pem"),"-out",join(tlsDir,"cert.pem"),"-days","1","-subj","/CN=127.0.0.1"],{stdio:"ignore"});
const fixtureToken="t".repeat(43),fixtureCookie="__Host-smarton-session="+fixtureToken;
const fixtureTag=createHmac("sha256",Buffer.alloc(32,7)).update(fixtureToken).digest("hex");
const replacementToken="u".repeat(43),replacementCookie="__Host-smarton-session="+replacementToken;
const replacementTag=createHmac("sha256",Buffer.alloc(32,7)).update(replacementToken).digest("hex");
let cookieEnabled=false,replacementEnabled=false,fixtureLogoutFail=false,fixtureLogoutCalls=0,holdLogout=false,releaseLogout=null;
let queueMode="unavailable",holdQueue=false,releaseQueue=null;
const queueKeys=["planned","running","review_pending","accepted","retry_wait","failed","unknown_external"];
const queueCounts=n=>Object.fromEntries(queueKeys.map((k,i)=>[k,n===0?0:n+i]));
let budgetMode="unavailable",holdBudget=false,releaseBudget=null,budgetCalls=0;
const budgetFixture=(kind,periodStart,currency,n)=>({schemaVersion:1,kind,periodStart,currency,unit:"minor_currency_unit",
  capMinor:n,heldMinor:n?200:0,settledMinor:n?300:0,unknownHeldMinor:n?50:0,unknownHoldCount:n?2:0,availableMinor:n?n-500:0});
let publicFlow=false,loginExpired=true,loginActive=false,callbackLaxOnly=false,publicStarts=0;
let providerVisits=0,callbackVisits=0,callbackFacts=null,providerHasCustomerCookie=false;
let vaultMode="denied",vaultConfigured=false,vaultCap=null,vaultCalls=0,holdVault=false,releaseVault=null;
const fixtureKey="sk-"+"z".repeat(24);
const testBinding="q".repeat(43),strictBrowser="__Host-smarton-browser-session="+testBinding,laxBinding="__Host-smarton-login-binding="+testBinding;
const server=https.createServer({key:readFileSync(join(tlsDir,"key.pem")),cert:readFileSync(join(tlsDir,"cert.pem"))},(req,res)=>{
 const json=(status,value,headers={})=>{res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store",...headers});res.end(JSON.stringify(value))};
 if(publicFlow){
   const cookie=req.headers.cookie||"";
   if(req.url==="/login/status")return json(200,{available:true});
   if(req.url==="/login"){
     if(!cookie.includes(strictBrowser)){res.writeHead(303,{Location:"/login","Set-Cookie":[strictBrowser+"; Path=/; Secure; HttpOnly; SameSite=Strict",laxBinding+"; Path=/; Secure; HttpOnly; SameSite=Lax"]});return res.end();}
     publicStarts++;res.writeHead(303,{Location:fixtureIssuer+"__oidc_fixture","Set-Cookie":"__Host-smarton-oidc=fixture; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300"});return res.end();
   }
   if(req.url==="/__oidc_fixture"){
     // Commit an actual separate-site document first. A chain of server
     // redirects from the customer page can retain initiator-site context
     // and is not an unambiguous test of a cross-site user return.
     providerVisits++;providerHasCustomerCookie=cookie.includes("__Host-smarton");
     res.writeHead(200,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});
     return res.end('<!doctype html><title>Fixture identity provider</title><a id="return-to-customer" href="'+url+'oidc/callback">Continue</a>');
   }
   if(req.url==="/oidc/callback"){
     callbackVisits++;
     callbackFacts={lax:cookie.includes(laxBinding),challenge:cookie.includes("__Host-smarton-oidc=fixture"),
       strict:cookie.includes(strictBrowser),crossSite:req.headers["sec-fetch-site"]==="cross-site"};
     callbackLaxOnly=callbackFacts.lax&&callbackFacts.challenge&&!callbackFacts.strict&&callbackFacts.crossSite;
     if(loginExpired||!callbackLaxOnly)return json(403,{});
     loginActive=true;res.writeHead(303,{Location:url});return res.end();
   }
   if(req.url==="/v1/session/status")return loginActive&&cookie.includes(strictBrowser)?json(200,{authenticated:true,viewTag:fixtureTag}):json(401,{authenticated:false});
 }
 if(req.url==="/v1/session/status"){
   if(replacementEnabled&&req.headers.cookie===replacementCookie)return json(200,{authenticated:true,viewTag:replacementTag});
   return cookieEnabled&&req.headers.cookie===fixtureCookie?json(200,{authenticated:true,viewTag:fixtureTag}):json(401,{authenticated:false});
 }
 if(req.url.startsWith("/v1/admin/provider-key/")){
   const valid= cookieEnabled&&req.headers.cookie===fixtureCookie&&req.headers["x-smarton-session-view"]===fixtureTag&&!req.headers.authorization;
   const headers={"X-SMARTON-Session-View":fixtureTag};
   if(!valid||vaultMode==="denied")return json(403,{},headers);
   if(req.url.endsWith("/status")&&req.method==="GET")return json(200,{deliveryAuthorized:true,configured:vaultConfigured,monthlyCapMinor:vaultCap},headers);
   if(req.method!=="POST"||req.headers["x-smarton-csrf"]!=="1"||req.headers.origin!==url.slice(0,-1))return json(403,{},headers);
   vaultCalls++;let raw="";
   req.on("data",chunk=>{if(raw.length<4096)raw+=chunk.toString("utf8")});
   req.on("end",()=>{
     try{
       const body=JSON.parse(raw);raw="";
       if(req.url.endsWith("/rotate")){
         if(body.apiKey!==fixtureKey||!Number.isSafeInteger(body.monthlyCapMinor)||body.monthlyCapMinor<1)return json(400,{},headers);
         vaultConfigured=true;vaultCap=body.monthlyCapMinor;
       }else if(req.url.endsWith("/cap")){
         if(!vaultConfigured||!Number.isSafeInteger(body.monthlyCapMinor)||body.monthlyCapMinor<1)return json(400,{},headers);
         vaultCap=body.monthlyCapMinor;
       }else if(req.url.endsWith("/revoke")){vaultConfigured=false;vaultCap=null;}
       else return json(404,{},headers);
       // Test malicious echo deliberately; the browser must discard it.
       const reply=vaultMode==="echo"?{configured:vaultConfigured,apiKey:fixtureKey}:{configured:vaultConfigured};
       const send=()=>json(200,reply,headers);
       if(holdVault){releaseVault=send;return;}
       send();
     }catch{return json(400,{},headers);}
   });return;
 }
 if(req.url==="/v1/jobs/status"){
   const isA=cookieEnabled&&req.headers.cookie===fixtureCookie;
   const isB=replacementEnabled&&req.headers.cookie===replacementCookie;
   const tag=isA?fixtureTag:isB?replacementTag:null;
   if(!tag||req.method!=="GET"||req.headers.authorization||req.headers["x-smarton-session-view"]!==tag)return json(401,{});
   const headers={"X-SMARTON-Session-View":tag};
   if(holdQueue&&isA){releaseQueue=()=>json(200,{counts:queueCounts(77)},headers);return;}
   if(queueMode==="unavailable")return json(503,{},headers);
   return json(200,{counts:queueCounts(isB?31:queueMode==="zero"?0:7)},headers);
 }
 const budgetRoute=/^\/v1\/budgets\/(operating|ads)\/([2-9][0-9]{3}-(?:0[1-9]|1[0-2])-01)\/(USD|EUR|TRY|GBP|AED)$/.exec(req.url);
 if(budgetRoute){
   budgetCalls++;
   const isA=cookieEnabled&&req.headers.cookie===fixtureCookie;
   const isB=replacementEnabled&&req.headers.cookie===replacementCookie;
   const tag=isA?fixtureTag:isB?replacementTag:null;
   if(!tag||req.method!=="GET"||req.headers.authorization||req.headers["x-smarton-session-view"]!==tag)return json(401,{});
   const headers={"X-SMARTON-Session-View":tag},scope=budgetRoute.slice(1);
   if(holdBudget&&isA){releaseBudget=()=>json(200,budgetFixture(...scope,7700),headers);return;}
   if(budgetMode==="unavailable"||budgetMode==="denied")return json(budgetMode==="denied"?403:503,{},headers);
   return json(200,budgetFixture(...scope,budgetMode==="zero"?0:isB?3100:1000),headers);
 }
 if(req.url==="/v1/session/logout"){
   fixtureLogoutCalls++;
   if(req.method!=="POST"||req.headers["x-smarton-csrf"]!=="1"||req.headers["x-smarton-session-view"]!==fixtureTag||
      req.headers.origin!==url.slice(0,-1)||req.headers.authorization||req.headers.cookie!==fixtureCookie)return json(403,{});
   if(fixtureLogoutFail)return json(503,{});
   cookieEnabled=false;
   // Authoritative revocation does not send a cookie deletion, even delayed.
   if(holdLogout){releaseLogout=()=>json(200,{authenticated:false});return;}
   return json(200,{authenticated:false});
 }
 if(req.url==="/__fixture_replacement"){
   replacementEnabled=true;return json(200,{},{"Set-Cookie":replacementCookie+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300"});
 }
 if(req.url==="/__fixture_cookie"){
   cookieEnabled=true;return json(200,{},{"Set-Cookie":fixtureCookie+"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300"});
 }
 const name=req.url==="/"? "index.html": req.url.slice(1);
 if(!allowed.has(name)){res.writeHead(404);return res.end();}
 const type=types[name.slice(name.lastIndexOf("."))];res.writeHead(200,{"Content-Type":type+"; charset=utf-8","Cache-Control":"no-store"});res.end(readFileSync(join(root,name)));
});
server.listen(0,"127.0.0.1");await once(server,"listening");const url="https://127.0.0.1:"+server.address().port+"/";const fixtureIssuer="https://smarton-idp.test:"+server.address().port+"/";
const profile=mkdtempSync(join(tmpdir(),"smarton-customer-chrome-"));
const chrome=spawn(process.env.CHROME_PATH||"/usr/bin/chromium",[
 "--headless","--remote-debugging-pipe",`--user-data-dir=${profile}`,
 "--ignore-certificate-errors","--no-proxy-server","--disable-background-networking","--disable-component-update","--disable-sync","--no-first-run",
 "--host-resolver-rules=MAP smarton-idp.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost","--disable-dev-shm-usage","about:blank"
],{stdio:["ignore","ignore","inherit","pipe","pipe"]});
const closed=once(chrome,"close");
let sessionId,seq=0,buf="";const pending=new Map(),outside=[],topNavigations=[];
chrome.stdio[4].setEncoding("utf8").on("data",chunk=>{
 buf+=chunk;const frames=buf.split("\0");buf=frames.pop();
 for(const frame of frames){if(!frame)continue;const m=JSON.parse(frame);
 if(m.method==="Network.requestWillBeSent"&&/^https?:/.test(m.params.request.url)&&!m.params.request.url.startsWith(url)&&!m.params.request.url.startsWith(fixtureIssuer))outside.push(m.params.request.url);
 if(m.sessionId===sessionId&&m.method==="Page.frameNavigated"&&!m.params.frame.parentId)topNavigations.push(m.params.frame.url);
 if(m.id&&pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id)}}
});
function send(method,params={}){
 return new Promise((resolve,reject)=>{
   const id=++seq,timer=setTimeout(()=>reject(new Error(method+" timeout")),method==="Browser.getVersion"?60000:20000);
   pending.set(id,m=>{clearTimeout(timer);m.error?reject(new Error(m.error.message)):resolve(m.result)});
   chrome.stdio[3].write(JSON.stringify({id,sessionId,method,params})+"\0");
 });
}
async function evaluate(expression){const result=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});assert(!result.exceptionDetails,result.exceptionDetails?.exception?.description);return result.result.value;}
const paint=()=>evaluate("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r(true))))");
// A cross-site top-level navigation destroys the previous Runtime execution
// context. Use actual mouse input instead of awaiting JS .click() across
// that boundary; require the exact new top-level frame and loaded document.
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const transitionError=e=>e instanceof Error&&e.message==="Inspected target navigated or closed";
async function waitNavigation(expected,from,condition="true"){
 const until=Date.now()+12000;
 while(Date.now()<until){
   if(topNavigations.slice(from).includes(expected)){
     try{
       if(await evaluate("location.href==="+JSON.stringify(expected)+"&&document.readyState==='complete'&&("+condition+")"))return;
     }catch(e){if(!transitionError(e))throw e;}
   }
   await delay(40);
 }
 throw new Error("Expected top-level navigation/load not observed: "+expected);
}
async function clickNavigate(selector,expected,condition="true"){
 const rect=await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e||e.disabled)return null;e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2};})()`);
 assert(rect&&Number.isFinite(rect.x)&&Number.isFinite(rect.y),"transition target visible");
 const from=topNavigations.length;
 await send("Input.dispatchMouseEvent",{type:"mousePressed",button:"left",clickCount:1,...rect});
 try{await send("Input.dispatchMouseEvent",{type:"mouseReleased",button:"left",clickCount:1,...rect});}
 catch(e){if(!transitionError(e))throw e;}
 // Even if the release reply was interrupted by navigation, no retry:
 // the desired exact frame event + DOM state is mandatory.
 await waitNavigation(expected,from,condition);
}
async function navigateLoaded(expected,condition="true"){
 const from=topNavigations.length;
 await send("Page.navigate",{url:expected});
 await waitNavigation(expected,from,condition);
}

const chooseBudget=()=>evaluate(`(()=>{const f=document.querySelector('.budget-scope');for(const [name,value] of [['kind','operating'],['period','2026-12'],['currency','USD']]){
 const input=f.elements.namedItem(name);input.value=value;input.dispatchEvent(new Event('change',{bubbles:true}));}return !f.querySelector('button').disabled;})()`);
const submitBudget=()=>evaluate("document.querySelector('.budget-scope button').click()");
const waitBudget=async()=>{for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('.budget-grid')?.getAttribute('aria-busy')==='false'"))break;}};

function check(ok,label){assert.ok(ok,label);checks++;}
let checks=0;
try{
 await send("Browser.getVersion");
 const t=await send("Target.createTarget",{url:"about:blank"});
 const attached=await send("Target.attachToTarget",{targetId:t.targetId,flatten:true});sessionId=attached.sessionId;
 await send("Page.enable");await send("Runtime.enable");await send("Network.enable");
 mkdirSync("customer-shots",{recursive:true});
 for(const [w,h] of [[1440,900],[390,844],[320,720]]){
   await send("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:1,mobile:false});
   await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"reduce"}]});
   await send("Page.navigate",{url});let loaded=false;
   for(let i=0;i<80;i++){await paint();if(await evaluate("document.readyState==='complete' && !!document.querySelector('h1') && document.querySelector('main')?.getAttribute('aria-busy')==='false'")){loaded=true;break}}
   if(!loaded)console.log(JSON.stringify(await evaluate("({title:document.title,protocol:location.protocol,root:!!document.querySelector('#customer-root'),main:!!document.querySelector('main')})")));
   check(loaded,"initial product shell");
   for(const lang of ["TR","EN"]){
     await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
     check(await evaluate(`document.documentElement.lang===${JSON.stringify(lang.toLowerCase())}`),"language selection");
     check(await evaluate("document.documentElement.scrollWidth<=innerWidth && document.body.scrollWidth<=innerWidth"),"no horizontal overflow");
     check(await evaluate("[...document.querySelectorAll('nav button,.lang button,.action')].every(b=>{let r=b.getBoundingClientRect();return r.height>=44&&r.width>=44})"),"minimum usable target");
     check(await evaluate(`(()=>{const rgb=s=>s.match(/\\d+(?:\\.\\d+)?/g).slice(0,3).map(Number);const L=a=>a.map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;}).reduce((s,v,i)=>s+v*[.2126,.7152,.0722][i],0);const ratio=(f,b)=>(Math.max(L(f),L(b))+.05)/(Math.min(L(f),L(b))+.05);const nav=getComputedStyle(document.querySelector('nav button:not([aria-pressed="true"])'));const muted=getComputedStyle(document.querySelector('.status-strip dt'));const selected=getComputedStyle(document.querySelector('.lang button[aria-pressed="true"]'));return ratio(rgb(nav.color),[208,214,224])>=4.5&&ratio(rgb(muted.color),[208,214,224])>=4.5&&ratio(rgb(selected.color),rgb(selected.backgroundColor))>=4.5})()`),"text contrast against conservative surface and selected control");
     const expectedViews=lang==="TR"?["Genel bakış","Strateji","Ajanlar ve faaliyetler","Rakip analizi","İçerik stüdyosu","Bağlantılar","Pazarlama profilleri","Maliyetler ve bütçeler","Raporlar","Denetim ve istisnalar"]:["Overview","Strategy","Agents and activity","Competitor insights","Creative studio","Connections","Marketing profiles","Costs and budgets","Reports","Audit and exceptions"];
     check(await evaluate(`JSON.stringify([...document.querySelectorAll('nav button')].map(b=>b.textContent.trim()))===${JSON.stringify(JSON.stringify(expectedViews))} && !!document.querySelector('nav').getAttribute('aria-label')`),"ten exact named customer views");
     check(await evaluate("document.querySelector('.primary').disabled && document.querySelector('.wordmark').textContent==='SMARTon'"),"unconnected no fake login and mark preserved");
     check(await evaluate(`document.querySelector('.primary').textContent===${JSON.stringify(lang==="TR"?"Müşteri girişi şu anda açık değil":"Customer sign-in is not open right now")}`),"closed sign-in says why");
     check(await evaluate("document.querySelector('.status-strip').innerText.includes('"+(lang==="TR"?"Hesap bağlı değil":"Account not connected")+"')"),"honest account unavailable");
     await evaluate("document.querySelector('nav button:nth-child(2)').click()");await paint();
     check(await evaluate("document.querySelector('.strategy-block [role=status]')!==null && document.querySelector('.strategy-block button.action').disabled && document.querySelector('nav button:nth-child(2)').getAttribute('aria-pressed')==='true'"),"unconnected strategy truthful");
     await evaluate("document.querySelector('nav button:nth-child(1)').click()");
     check(await evaluate("document.querySelector('main h1')!==null && getComputedStyle(document.querySelector('nav button')).transitionDuration==='0s'"),"reduced motion");
     const img=await send("Page.captureScreenshot",{format:"png",fromSurface:true});
     writeFileSync(`customer-shots/${w}-${lang.toLowerCase()}.png`,Buffer.from(img.data,"base64"));
   }
 }
 // A mobile explicit navigation intentionally moves focus to the selected heading.
 // Start a fresh top-level document so browser sequential navigation starts at
 // its first focusable element rather than after the previous section heading.
 await navigateLoaded("about:blank");
 await navigateLoaded(url,"document.querySelector('main')?.getAttribute('aria-busy')==='false'");
 check(await evaluate("document.activeElement===document.body"),"fresh keyboard starting state");
 await send("Input.dispatchKeyEvent",{type:"keyDown",key:"Tab",code:"Tab",windowsVirtualKeyCode:9});
 await send("Input.dispatchKeyEvent",{type:"keyUp",key:"Tab",code:"Tab",windowsVirtualKeyCode:9});
 check(await evaluate("document.activeElement.matches('a,button')&&getComputedStyle(document.activeElement).outlineStyle!=='none'"),"visible keyboard focus");
 // A synthetic trusted provider is a test fixture only. Verify actual component
 // clears old account data on session generation changes; never capture it.
 await evaluate(`(async()=>{const m=await import('/panel.mjs');let listener,active=true,completeSignOut;window.signOutCalls=0;
 const fixture={getAccount:()=>active?{verified:true,displayName:'Synthetic account A',displayId:'A-0001'}:null,
 getSessionToken:()=>active?'synthetic-token-00001':null,getSnapshotReference:()=>({name:'sample',version:1}),
 subscribe:f=>{listener=f;return()=>{}},signOut:()=>{window.signOutCalls++;return new Promise(resolve=>{completeSignOut=()=>{active=false;resolve(true)};window.finishSignOut=completeSignOut})}};
 window.panelTest=m.mountCustomerPanel(document.getElementById('customer-root'),{session:fixture,client:{health:()=>({state:'HEALTHY'}),readiness:()=>({state:'READY'}),snapshot:()=>({state:'AVAILABLE',snapshot:{name:'sample',version:1,total:999999}})}});
 await window.panelTest.refresh();return true})()`);
 check(await evaluate("document.body.innerText.includes('Synthetic account A') && !document.body.innerText.includes('999999')"),"actual state identity and no invented report value");
 await evaluate("document.querySelector('.primary').click();document.querySelector('.primary').click()");await paint();
 check(await evaluate("!document.body.innerText.includes('Synthetic account A')&&document.querySelector('.primary').disabled&&window.signOutCalls===1"),"pending logout clears account and suppresses duplicate action");
 await evaluate("window.finishSignOut()");for(let i=0;i<20;i++)await paint();
 check(await evaluate("!document.body.innerText.includes('Synthetic account A')"),"acknowledged logout removes account details");
 // Remount with independently delayed A and B. A returns last, then
 // unrelated locale/navigation rerenders must retain only B's snapshot.
 await evaluate(`(async()=>{window.panelTest.destroy();const m=await import('/panel.mjs');let account='A',listener;window.snapshotAStarted=false;
 const fixture={getAccount:()=>({verified:true,displayName:'Race account '+account,displayId:account+'-race'}),
 getSessionToken:()=>account,getSnapshotReference:()=>({name:'race-'+account,version:1}),
 subscribe:f=>{listener=f;return()=>{}}};
 const client={health:()=>({state:'HEALTHY'}),readiness:()=>({state:'READY'}),snapshot:name=>name==='race-A'?new Promise(resolve=>{
 window.snapshotAStarted=true;window.resolveA=()=>resolve({state:'AVAILABLE',snapshot:{name:'race-A',version:1}})
 }):({state:'AVAILABLE',snapshot:{name:'race-B',version:2}})};
 window.switchB=()=>{account='B';listener({});};
 window.panelTest=m.mountCustomerPanel(document.getElementById('customer-root'),{session:fixture,client});return true})()`);
 for(let i=0;i<20&&!await evaluate("window.snapshotAStarted");i++)await paint();
 check(await evaluate("window.snapshotAStarted"),"delayed account A snapshot started");
 await evaluate("window.switchB()");for(let i=0;i<20;i++)await paint();
 check(await evaluate("document.body.innerText.includes('Race account B')&&document.body.innerText.includes('race-B')"),"new account B committed before delayed A");
 await evaluate("window.resolveA()");for(let i=0;i<10;i++)await paint();
 for(const code of ["TR","EN"]){
   await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(code)}).click()`);
   await evaluate("document.querySelector('nav button:nth-child(2)').click();document.querySelector('nav button:nth-child(1)').click()");
   await paint();
   check(await evaluate("document.body.innerText.includes('Race account B')&&document.body.innerText.includes('race-B')&&!document.body.innerText.includes('Race account A')&&!document.body.innerText.includes('race-A')"),"late A cannot overwrite B on locale/navigation "+code);
 }
 // Explicit signed-out null is different from rejected, undefined or timed
 // out reads. The logout gate must stay closed until a successful null.
 await evaluate(`(async()=>{window.panelTest.destroy();const m=await import('/panel.mjs');let mode='account';
 const fixture={getAccount:()=>{if(mode==='error')throw new Error('unavailable');if(mode==='timeout')return new Promise(()=>{});if(mode==='undefined')return undefined;if(mode==='malformed')return {verified:false};if(mode==='absent')return null;return {verified:true,displayName:'Logout race account',displayId:'logout-race'};},
 getSessionToken:()=>null,getSnapshotReference:()=>null,subscribe:()=>()=>{},
 signOut:()=>{mode='error';return true;},signIn:()=>{window.unexpectedSignIn=true;return true;}};
 window.logoutMode=v=>{mode=v};window.panelTest=m.mountCustomerPanel(document.getElementById('customer-root'),{session:fixture});
 await window.panelTest.refresh();return true})()`);
 check(await evaluate("document.body.innerText.includes('Logout race account')"),"logout gate fixture account visible");
 await evaluate("document.querySelector('.primary').click()");for(let i=0;i<10;i++)await paint();
 const pendingGate="document.querySelector('.primary').disabled&&!document.body.innerText.includes('Logout race account')&&document.querySelector('.status-strip').innerText.includes('Sign-out confirmation pending')";
 check(await evaluate(pendingGate),"failed account read preserves logout gate");
 await evaluate("window.logoutMode('undefined');window.panelTest.refresh()");await paint();
 check(await evaluate(pendingGate),"undefined account read preserves logout gate");
 await evaluate("window.logoutMode('malformed');window.panelTest.refresh()");await paint();
 check(await evaluate(pendingGate),"malformed account read preserves logout gate");
 await evaluate("window.logoutMode('timeout');void window.panelTest.refresh();true");
 check(await evaluate(pendingGate),"in-flight account read preserves logout gate");
 // Wait for the actual production 8 second timeout, not a stubbed timer.
 await evaluate("new Promise(r=>setTimeout(()=>r(true),8300))");
 check(await evaluate(pendingGate),"timed-out account read preserves logout gate");
 await evaluate("document.querySelector('.primary').click()");await paint();
 check(await evaluate("!window.unexpectedSignIn"),"pending sign-in is not invoked");
 await evaluate("window.logoutMode('absent');window.panelTest.refresh()");await paint();
 check(await evaluate("!document.querySelector('.primary').disabled&&!document.body.innerText.includes('Logout race account')"),"only explicit null confirms logout and restores sign-in control");
 // Real localhost HTTPS cookie transport, no production endpoint or IDP.
 // Browser receives fixture-only HttpOnly cookie; application sees only tag.
 await evaluate("window.panelTest.destroy();true");
 for(const [w,h] of [[1440,900],[390,844],[320,720]]){
   await send("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:1,mobile:false});
   queueMode="zero";
   await evaluate("fetch('/__fixture_cookie',{credentials:'same-origin'}).then(r=>r.ok)");
   await send("Page.navigate",{url});
   for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('.primary')&&!document.querySelector('.primary').disabled"))break;}
   check(await evaluate("!document.cookie.includes('__Host-smarton-session')&&!document.body.innerText.includes("+JSON.stringify(fixtureToken)+")"),"HttpOnly token invisible");
   for(const lang of ["TR","EN"]){
     await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
     check(await evaluate("document.querySelector('.status-strip').innerText.includes('"+(lang==="TR"?"Doğrulanmış oturum":"Verified session")+"')"),"cookie session status "+w+" "+lang);
     check(await evaluate("!document.querySelector('.primary').disabled&&document.documentElement.scrollWidth<=innerWidth"),"cookie logout control and viewport");
     await evaluate("document.querySelector('nav button:nth-child(3)').click()");await paint();
     check(await evaluate("document.querySelectorAll('.queue-cell').length===7&&[...document.querySelectorAll('.queue-cell dd')].every(x=>x.textContent==='0')"),"verified zero queue counts "+w+" "+lang);
     check(await evaluate("document.documentElement.scrollWidth<=innerWidth&&document.querySelectorAll('.queue-heading [role=status]').length===1"),"queue mobile ledger and single local status");
     check(await evaluate("document.querySelector('.queue-note').textContent.includes('"+(lang==="TR"?"aktif ajan sayısı":"active-agent counts")+"')"),"not active agent claim");
   }
   queueMode="positive";
   await evaluate("document.querySelector('.controls .action').click()");
   for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('[data-queue-key=planned] dd')?.textContent==='7'"))break;}
   for(const lang of ["TR","EN"]){
     await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
     check(await evaluate("document.querySelector('[data-queue-key=planned] dd').textContent==='7'&&document.querySelector('[data-queue-key=unknown_external] dd').textContent==='13'&&document.documentElement.scrollWidth<=innerWidth"),"verified positive queue "+w+" "+lang);
   }
   queueMode="unavailable";
   await evaluate("document.querySelector('.controls .action').click()");
   for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('main')?.getAttribute('aria-busy')==='false'"))break;}
   for(const lang of ["TR","EN"]){
     await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
     check(await evaluate("[...document.querySelectorAll('.queue-cell dd')].every(x=>x.textContent==='"+(lang==="TR"?"Veri yok":"Not available")+"')&&document.querySelector('.queue-badge').textContent==='"+
       (lang==="TR"?"Kuyruk durumu bilinmiyor":"Queue status unavailable")+"'"),"unavailable is unknown not zero "+w+" "+lang);
   }
   // Read-only budget scope must be explicitly chosen. Missing authority is
   // never rendered as a measured zero or a provider actual cost.
   await evaluate("document.querySelector('nav button:nth-child(8)').click()");await paint();
   const beforeBudget=budgetCalls;
   check(await evaluate("document.querySelector('.budget-scope button').disabled&&[...document.querySelectorAll('.budget-grid dd')].every(x=>x.textContent==='Not available')"),"explicit budget selection and unknown initial");
   check(budgetCalls===beforeBudget,"no automatic budget request");
   check(await chooseBudget(),"native explicit budget controls");
   for(const mode of ["zero","positive","denied","unavailable"]){
     budgetMode=mode;await submitBudget();await waitBudget();
     for(const lang of ["TR","EN"]){
       await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
       const available=mode==="zero"||mode==="positive";
       if(available){
         check(await evaluate(`document.querySelector('.budget-block .queue-badge').textContent===${JSON.stringify(lang==="TR"?"Doğrulanmış defter yanıtı":"Verified ledger response")}&&document.querySelector('[data-budget-key=capMinor] dd').textContent.includes(${JSON.stringify(mode==="zero"?(lang==="TR"?"0,00":"0.00"):(lang==="TR"?"10,00":"10.00"))})&&document.querySelector('[data-budget-key=unknownHoldCount] dd').textContent===${JSON.stringify(mode==="zero"?"0":"2")}`),"budget "+mode+" "+w+" "+lang);
       }else{
         check(await evaluate(`[...document.querySelectorAll('.budget-grid dd')].every(x=>x.textContent===${JSON.stringify(lang==="TR"?"Veri yok":"Not available")})`),"budget denied/missing unknown "+w+" "+lang);
       }
       check(await evaluate("document.documentElement.scrollWidth<=innerWidth&&document.querySelectorAll('.budget-block [role=status]').length===1&&[...document.querySelectorAll('.budget-scope select,.budget-scope input,.budget-scope button')].every(x=>x.getBoundingClientRect().height>=44)"),"budget native accessible controls");
       check(await evaluate(`document.querySelector('.budget-block').innerText.includes(${JSON.stringify(lang==="TR"?"bağımsız doğrulanmış sağlayıcı":"independently verified provider")})`),"ledger not provider actual");
     }
   }
   budgetMode="positive";await submitBudget();await waitBudget();
   fixtureLogoutFail=true;
   const before=fixtureLogoutCalls;
   await evaluate("document.querySelector('.primary').click()");
   for(let i=0;i<80;i++){await paint();if(await evaluate("!document.querySelector('.primary').disabled"))break;}
   check(fixtureLogoutCalls===before+1&&await evaluate("document.querySelector('.status-strip').innerText.includes('Sign-out confirmation pending')&&!document.querySelector('.primary').disabled"),"uncertain logout retry pending");
   check(await evaluate("[...document.querySelectorAll('.budget-grid dd')].every(x=>x.textContent==='Not available')&&document.querySelector('.budget-scope button').disabled"),"budget cleared immediately on logout");
   fixtureLogoutFail=false;
   await evaluate("document.querySelector('.primary').click()");
   for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('.status-strip').innerText.includes('Account not connected')&&!document.querySelector('.status-strip').innerText.includes('Sign-out confirmation pending')"))break;}
   check(fixtureLogoutCalls===before+2&&await evaluate("document.querySelector('.primary').disabled&&document.querySelector('.status-strip').innerText.includes('Account not connected')&&!document.querySelector('.status-strip').innerText.includes('Sign-out confirmation pending')"),"explicit logout and unconfigured sign-in");
 }
 // Actual local HTTPS cookie session race: delay A queue response, issue
 // replacement B cookie, refresh then deliver A. B's count must survive.
 queueMode="positive";holdQueue=true;releaseQueue=null;
 await evaluate("fetch('/__fixture_cookie',{credentials:'same-origin'}).then(r=>r.ok)");
 await send("Page.navigate",{url});
 for(let i=0;i<80&&!releaseQueue;i++)await paint();
 check(typeof releaseQueue==="function","A queue response held");
 await evaluate("fetch('/__fixture_replacement',{credentials:'same-origin'}).then(r=>r.ok)");
 // Refresh button is disabled while loading; browser focus is the real
 // cross-tab refresh signal used by the production cookie provider.
 holdQueue=false;
 await evaluate("window.dispatchEvent(new Event('focus'));document.querySelector('nav button:nth-child(3)').click()");
 for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('[data-queue-key=planned] dd')?.textContent==='31'"))break;}
 check(await evaluate("document.querySelector('[data-queue-key=planned] dd').textContent==='31'"),"B scoped queue committed");
 releaseQueue();
 for(let i=0;i<20;i++)await paint();
 for(const lang of ["TR","EN"]){
   await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);
   await evaluate("document.querySelector('nav button:nth-child(1)').click();document.querySelector('nav button:nth-child(3)').click()");
   await paint();
   check(await evaluate("document.querySelector('[data-queue-key=planned] dd').textContent==='31'&&!document.querySelector('.queue-grid').textContent.includes('77')"),"late A cannot replace B queue "+lang);
 }
 // Delay A budget read, replace session with B, explicitly read again.
 // A may not overwrite B even when locale/navigation is changed later.
 queueMode="unavailable";budgetMode="positive";holdBudget=true;releaseBudget=null;
 await evaluate("fetch('/__fixture_cookie',{credentials:'same-origin'}).then(r=>r.ok)");
 await send("Page.navigate",{url});
 for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('.primary')&&!document.querySelector('.primary').disabled"))break;}
 await evaluate("document.querySelector('nav button:nth-child(8)').click()");await chooseBudget();await submitBudget();
 for(let i=0;i<80&&!releaseBudget;i++)await paint();
 check(typeof releaseBudget==="function","A budget response held");
 await evaluate("fetch('/__fixture_replacement',{credentials:'same-origin'}).then(r=>r.ok)");
 holdBudget=false;await evaluate("window.dispatchEvent(new Event('focus'))");
 for(let i=0;i<80;i++){await paint();if(await evaluate("!document.querySelector('.budget-scope button')?.disabled"))break;}
 await submitBudget();await waitBudget();
 check(await evaluate("document.querySelector('[data-budget-key=capMinor] dd').textContent.includes('31.00')"),"B budget committed");
 releaseBudget();for(let i=0;i<20;i++)await paint();
 for(const lang of ["TR","EN"]){
   await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);
   await evaluate("document.querySelector('nav button:nth-child(1)').click();document.querySelector('nav button:nth-child(8)').click()");await paint();
   check(await evaluate(`document.querySelector('[data-budget-key=capMinor] dd').textContent.includes(${JSON.stringify(lang==="TR"?"31,00":"31.00")})`),"late A cannot replace B budget "+lang);
 }
 budgetMode="unavailable";
 queueMode="unavailable";
 // Simulate another tab receiving a new session while old A logout is
 // already committed but the response is held. A cannot delete B's cookie.
 await evaluate("fetch('/__fixture_cookie',{credentials:'same-origin'}).then(r=>r.ok)");
 await send("Page.navigate",{url});
 for(let i=0;i<80;i++){await paint();if(await evaluate("document.querySelector('.primary')&&!document.querySelector('.primary').disabled"))break;}
 holdLogout=true;
 await evaluate("document.querySelector('.primary').click()");
 for(let i=0;i<80&&!releaseLogout;i++)await paint();
 check(typeof releaseLogout==="function","old A logout response held after revocation");
 await evaluate("fetch('/__fixture_replacement',{credentials:'same-origin'}).then(r=>r.ok)");
 holdLogout=false;releaseLogout();
 for(let i=0;i<80;i++){await paint();if(await evaluate("!document.querySelector('.primary').disabled"))break;}
 check(await evaluate("document.querySelector('.status-strip').innerText.includes('Sign-out confirmation pending')"),"A cannot confirm logout while B authenticated");
 check(await evaluate(`fetch('/v1/session/status',{credentials:'same-origin'}).then(r=>r.json()).then(v=>v.authenticated===true&&v.viewTag===${JSON.stringify(replacementTag)})`),"replacement B cookie survives delayed A response");
 await evaluate("document.querySelector('.primary').click()");
 for(let i=0;i<80;i++){await paint();if(await evaluate("!document.querySelector('.primary').disabled"))break;}
 check(await evaluate(`fetch('/v1/session/status',{credentials:'same-origin'}).then(r=>r.json()).then(v=>v.authenticated===true&&v.viewTag===${JSON.stringify(replacementTag)})`),"retry cannot revoke replacement B");
 // Actual synthetic HTTPS delivery-admin form; no external credentials or
 // provider calls, no logging of the fixture password.
 vaultMode="denied";vaultConfigured=false;vaultCap=null;
 await evaluate("fetch('/__fixture_cookie',{credentials:'same-origin'}).then(r=>r.ok)");
 await send("Page.navigate",{url});
 for(let i=0;i<100;i++){await paint();if(await evaluate("document.querySelector('.primary')&&!document.querySelector('.primary').disabled"))break;}
 await evaluate("document.querySelector('nav button:nth-child(6)').click()");await paint();
 check(await evaluate("!document.querySelector('.vault-form')"),"authenticated non-admin cannot see provider key form");
 vaultMode="allowed";
 await evaluate("document.querySelector('.controls .action').click()");
 for(let i=0;i<100;i++){await paint();if(await evaluate("!!document.querySelector('.vault-form')"))break;}
 check(await evaluate("document.querySelector('.vault-form input[type=password]')?.value===''&&document.querySelector('.vault-form input[inputmode=decimal]')?.value==='100'&&document.querySelector('.vault-block').innerText.includes('No approved cap')"),"delivery admin form suggests 100 USD without claiming approval");
 for(const [w,h] of [[1440,900],[390,844],[320,720]]){
   await send("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:1,mobile:false});
   for(const lang of ["TR","EN"]){
     await evaluate(`[...document.querySelectorAll('.lang button')].find(b=>b.textContent===${JSON.stringify(lang)}).click()`);await paint();
     check(await evaluate("document.documentElement.scrollWidth<=innerWidth&&[...document.querySelectorAll('.vault-form input,.vault-form button')].every(x=>x.getBoundingClientRect().height>=44)"),"delivery admin layout "+w+" "+lang);
   }
 }
 const noSecret="(()=>{const k='sk-'+'z'.repeat(24);return !document.body.innerText.includes(k)&&![...document.querySelectorAll('input')].some(x=>x.value===k)&&!JSON.stringify(localStorage).includes(k)&&!JSON.stringify(sessionStorage).includes(k);})()";
 holdVault=true;
 await evaluate("document.querySelector('.vault-form input[type=password]').value='sk-'+'z'.repeat(24);document.querySelector('.vault-form').requestSubmit();true");
 for(let i=0;i<100&&!releaseVault;i++)await paint();
 check(typeof releaseVault==="function"&&await evaluate(noSecret),"password cleared before pending network response");
 holdVault=false;releaseVault();
 for(let i=0;i<100;i++){await paint();if(await evaluate("document.querySelector('.vault-feedback')?.textContent==='Change confirmed; settings verified.'"))break;}
 check(vaultConfigured&&vaultCap===10000&&await evaluate(noSecret),"rotate verified and no credential persisted or echoed");
 await evaluate("document.querySelector('.vault-form input[inputmode=decimal]').value='125.50';document.querySelectorAll('.vault-actions button')[1].click()");
 for(let i=0;i<100;i++){await paint();if(await evaluate("document.querySelector('.vault-feedback')?.textContent==='Change confirmed; settings verified.'"))break;}
 check(vaultCap===12550&&await evaluate("document.querySelector('.vault-block').innerText.includes('125.50')"),"authorized editable USD cap");
 vaultMode="echo";const beforeEcho=vaultCalls;
 await evaluate("document.querySelector('.vault-form input[type=password]').value='sk-'+'z'.repeat(24);document.querySelector('.vault-form').requestSubmit();true");
 for(let i=0;i<100;i++){await paint();if(await evaluate("!document.querySelector('.vault-form')"))break;}
 check(vaultCalls===beforeEcho+1&&await evaluate(noSecret)&&await evaluate("document.querySelector('.vault-feedback')?.textContent.includes('not verified')&&!document.querySelector('.vault-form')"),"malicious success echo rejected and no retry");
 vaultMode="allowed";
 await evaluate("document.querySelector('.vault-block button').click()");
 for(let i=0;i<100;i++){await paint();if(await evaluate("!!document.querySelector('.vault-form')"))break;}
 await evaluate("document.querySelectorAll('.vault-actions button')[2].click();document.querySelectorAll('.vault-actions button')[2].click()");
 for(let i=0;i<100;i++){await paint();if(await evaluate("document.querySelector('.vault-feedback')?.textContent==='Change confirmed; settings verified.'"))break;}
 check(!vaultConfigured&&vaultCap===null&&await evaluate(noSecret),"explicit confirmed revoke and no key visible");
 vaultMode="denied";
 // Local second-site redirect simulates browser cookie behavior only; actual
 // PostgreSQL/HTTPS harness independently executes the signed callback code.
 publicFlow=true;loginExpired=true;loginActive=false;
 await navigateLoaded(url,"!!document.querySelector('.primary')&&!document.querySelector('.primary').disabled");
 check(await evaluate("document.querySelector('.primary').textContent==='Sign in'&&!document.querySelector('.primary').disabled"),"configured login enabled");
 await clickNavigate(".primary",fixtureIssuer+"__oidc_fixture","!!document.querySelector('#return-to-customer')");
 check(providerVisits===1&&publicStarts===1&&!providerHasCustomerCookie,"separate-site IdP document loaded with no customer cookies "+JSON.stringify({providerVisits,publicStarts,providerHasCustomerCookie,page:await evaluate("location.hostname+location.pathname")}));
 await clickNavigate("#return-to-customer",url+"oidc/callback");
 check(callbackVisits===1&&callbackLaxOnly&&!loginActive,"cross-site expired callback sees only Lax credential and denies "+JSON.stringify(callbackFacts));
 loginExpired=false;
 await navigateLoaded(url,"!!document.querySelector('.primary')&&!document.querySelector('.primary').disabled");
 await clickNavigate(".primary",fixtureIssuer+"__oidc_fixture","!!document.querySelector('#return-to-customer')");
 check(providerVisits===2&&publicStarts===2&&!providerHasCustomerCookie,"retry reaches separate-site IdP with no customer cookies");
 await clickNavigate("#return-to-customer",url,"document.querySelector('.status-strip')?.innerText.includes('Verified session')");
 check(callbackVisits===2&&callbackLaxOnly&&loginActive&&await evaluate("document.querySelector('.status-strip')?.innerText.includes('Verified session')"),"retry obtains verified Strict session after cross-site return "+JSON.stringify(callbackFacts));
 check(await evaluate("!document.cookie.includes('__Host-smarton')"),"browser credentials remain HttpOnly");
 check(outside.length===0,"no outside network");
 console.log(JSON.stringify({checks,failed:0,externalRequests:outside.length,screenshots:6}));
}finally{try{await send("Browser.close")}catch{}chrome.kill();await closed.catch(()=>{});server.close();rmSync(profile,{recursive:true,force:true});rmSync(tlsDir,{recursive:true,force:true});}

