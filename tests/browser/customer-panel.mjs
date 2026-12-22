import assert from "node:assert/strict";
import http from "node:http";
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,rmSync} from "node:fs";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {join,resolve} from "node:path";
import {tmpdir} from "node:os";
const root=resolve("web/customer"), types={".html":"text/html",".mjs":"text/javascript",".css":"text/css"};
const allowed=new Set(["index.html","panel.css","panel.mjs","main.mjs","locale.mjs","api.mjs"]);
const server=http.createServer((req,res)=>{
 const name=req.url==="/"? "index.html": req.url.slice(1);
 if(!allowed.has(name)){res.writeHead(404);return res.end();}
 const type=types[name.slice(name.lastIndexOf("."))];res.writeHead(200,{"Content-Type":type+"; charset=utf-8","Cache-Control":"no-store"});res.end(readFileSync(join(root,name)));
});
server.listen(0,"127.0.0.1");await once(server,"listening");const url="http://127.0.0.1:"+server.address().port+"/";
const profile=mkdtempSync(join(tmpdir(),"smarton-customer-chrome-"));
const chrome=spawn(process.env.CHROME_PATH||"/usr/bin/chromium",[
 "--headless","--remote-debugging-pipe",`--user-data-dir=${profile}`,
 "--disable-background-networking","--disable-component-update","--disable-sync","--no-first-run",
 "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost","--disable-dev-shm-usage","about:blank"
],{stdio:["ignore","ignore","inherit","pipe","pipe"]});
const closed=once(chrome,"close");
let sessionId,seq=0,buf="";const pending=new Map(),outside=[];
chrome.stdio[4].setEncoding("utf8").on("data",chunk=>{
 buf+=chunk;const frames=buf.split("\0");buf=frames.pop();
 for(const frame of frames){if(!frame)continue;const m=JSON.parse(frame);
 if(m.method==="Network.requestWillBeSent"&&/^https?:/.test(m.params.request.url)&&!m.params.request.url.startsWith(url))outside.push(m.params.request.url);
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
     check(await evaluate("document.querySelectorAll('nav button').length===9 && document.querySelector('nav').getAttribute('aria-label')"),"nine named views");
     check(await evaluate("document.querySelector('.primary').disabled && document.querySelector('.wordmark').textContent==='SMARTon'"),"unconnected no fake login and mark preserved");
     check(await evaluate("document.querySelector('.status-strip').innerText.includes('"+(lang==="TR"?"Hesap bağlı değil":"Account not connected")+"')"),"honest account unavailable");
     await evaluate("document.querySelector('nav button:nth-child(2)').click()");await paint();
     check(await evaluate("document.querySelector('.notice[role=status]')!==null && document.querySelector('nav button:nth-child(2)').getAttribute('aria-pressed')==='true'"),"unconnected strategy truthful");
     await evaluate("document.querySelector('nav button:nth-child(1)').click()");
     check(await evaluate("document.querySelector('main h1')!==null && getComputedStyle(document.querySelector('nav button')).transitionDuration==='0s'"),"reduced motion");
     const img=await send("Page.captureScreenshot",{format:"png",fromSurface:true});
     writeFileSync(`customer-shots/${w}-${lang.toLowerCase()}.png`,Buffer.from(img.data,"base64"));
   }
 }
 await evaluate("document.activeElement.blur();window.scrollTo(0,0)");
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
 check(outside.length===0,"no outside network");
 console.log(JSON.stringify({checks,failed:0,externalRequests:outside.length,screenshots:6}));
}finally{try{await send("Browser.close")}catch{}chrome.kill();await closed.catch(()=>{});server.close();rmSync(profile,{recursive:true,force:true});}
