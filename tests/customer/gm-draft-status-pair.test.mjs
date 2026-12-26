// Actual browser-mounted customer panel; no provider, API or real identity.
import assert from "node:assert/strict";
import http from "node:http";
import {readFileSync,mkdtempSync,rmSync} from "node:fs";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {join,resolve} from "node:path";
import {tmpdir} from "node:os";

const root=resolve("web/customer");
const server=http.createServer((req,res)=>{
 if(req.url==="/"){res.writeHead(200,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});return res.end('<!doctype html><html lang="en"><body><div id="customer-root"></div></body></html>');}
 const name=req.url?.slice(1);
 if(!/^[a-z0-9-]+\.mjs$/.test(name||"")){res.writeHead(404);return res.end();}
 try{let source=readFileSync(join(root,name));res.writeHead(200,{"Content-Type":"text/javascript","Cache-Control":"no-store"});res.end(source);}
 catch{res.writeHead(404);res.end();}
});
server.listen(0,"127.0.0.1");await once(server,"listening");
const url="http://127.0.0.1:"+server.address().port+"/";
const profile=mkdtempSync(join(tmpdir(),"smarton-draft-pair-"));
const chrome=spawn(process.env.CHROME_PATH||"/usr/bin/chromium",[
 "--headless","--remote-debugging-pipe",`--user-data-dir=${profile}`,"--no-proxy-server",
 "--disable-background-networking","--disable-component-update","--disable-sync","--no-first-run",
 "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost","--disable-dev-shm-usage","about:blank"
],{stdio:["ignore","ignore","inherit","pipe","pipe"]});
const closed=once(chrome,"close");let sessionId,seq=0,buf="";const pending=new Map(),outside=[];
chrome.stdio[4].setEncoding("utf8").on("data",chunk=>{
 buf+=chunk;const frames=buf.split("\0");buf=frames.pop();
 for(const frame of frames){if(!frame)continue;const m=JSON.parse(frame);
 if(m.method==="Network.requestWillBeSent"&&/^https?:/.test(m.params.request.url)&&!m.params.request.url.startsWith(url))outside.push(m.params.request.url);
 if(m.id&&pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id)}}
});
function send(method,params={}){
 return new Promise((resolve,reject)=>{
   const id=++seq,timer=setTimeout(()=>reject(new Error(method+" timeout")),20000);
   pending.set(id,m=>{clearTimeout(timer);m.error?reject(new Error(m.error.message)):resolve(m.result)});
   chrome.stdio[3].write(JSON.stringify({id,sessionId,method,params})+"\0");
 });
}
async function evaluate(expression){const reply=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});assert(!reply.exceptionDetails,reply.exceptionDetails?.exception?.description);return reply.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression,label){
 const end=Date.now()+5000;while(Date.now()<end){try{if(await evaluate(expression))return;}catch(e){if(!/context.*destroyed|navigated/i.test(String(e)))throw e;}await delay(25);}throw new Error(label);
}
const paint=()=>evaluate("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r(true))))");
let checks=0;function check(ok,label){assert.ok(ok,label);checks++;}
const clickDraft="document.querySelector('.gm-customer-draft button').click()";
const clickStatus="document.querySelector('.gm-final-status button').click()";
const shown=label=>evaluate(`document.querySelector('[data-gm-customer-draft]').textContent.includes(${JSON.stringify(label)})`);
const resolveDraft=(i,label)=>evaluate(`window.pair.resolveDraft(${i},${JSON.stringify(label)})`);
const resolveStatus=(i,state)=>evaluate(`window.pair.resolveStatus(${i},${JSON.stringify(state)})`);
const draftIdle="document.querySelector('.gm-customer-draft').getAttribute('aria-busy')==='false'";
const statusIdle="document.querySelector('.gm-final-status').getAttribute('aria-busy')==='false'";
try{
 await send("Browser.getVersion");
 const target=await send("Target.createTarget",{url:"about:blank"});
 sessionId=(await send("Target.attachToTarget",{targetId:target.targetId,flatten:true})).sessionId;
 await send("Page.enable");await send("Runtime.enable");await send("Network.enable");
 await send("Page.navigate",{url});await until("location.href==="+JSON.stringify(url)+"&&document.readyState==='complete'","fixture page load");
 // Import exact shipping panel module. Only session/client transport is injected.
 await evaluate(`(async()=>{
  const m=await import('/panel.mjs');const binding='a'.repeat(64),drafts=[],statuses=[];
  const loc=s=>({tr:s,en:s});
  const value=label=>({state:'AVAILABLE',draft:{kind:'GM_FINAL_DRAFT',generationAuthorized:false,executionAuthorized:false,
    strategy:{objective:loc(label),recommendations:[{title:loc('Campaign draft'),rationale:loc('Review the campaign'),channel:'research',proposed_work:'research',metric:'sessions',horizon:'next_7_days',priority:'medium'}],limitations:[loc('Fixture only')]}}});
  const status=state=>({state:'AVAILABLE',finalStatus:{kind:'GM_FINAL_STATUS',state,generationAuthorized:false,executionAuthorized:false}});
  const session={mode:'cookie',getAccount:()=>({verified:true,verifiedSession:true}),getViewTag:()=>binding,
    verifyViewTag:tag=>tag===binding,subscribe:()=>()=>{}};
  const client={health:()=>({state:'HEALTHY'}),readiness:()=>({state:'READY'}),
    gmCustomerDraft:tag=>{if(tag!==binding)throw new Error('draft binding');return new Promise(resolve=>drafts.push(resolve))},
    gmFinalStatus:tag=>{if(tag!==binding)throw new Error('status binding');return new Promise(resolve=>statuses.push(resolve))}};
  window.pair={drafts,statuses,resolveDraft:(i,label)=>{drafts[i](label===null?{state:'UNAVAILABLE'}:value(label));return true;},
    resolveStatus:(i,state)=>{statuses[i](state===null?{state:'UNAVAILABLE'}:status(state));return true;}};
  window.panelTest=m.mountCustomerPanel(document.getElementById('customer-root'),{session,client});
  await window.panelTest.refresh();document.querySelectorAll('nav button')[1].click();return true;})()`);
 await until("!document.querySelector('.gm-customer-draft button').disabled&&!document.querySelector('.gm-final-status button').disabled","draft/status readers enabled");
 await evaluate("[...document.querySelectorAll('.lang button')].find(b=>b.textContent==='EN').click()");
 check(await evaluate("document.querySelector('.gm-customer-draft .subline').textContent.includes('may come from earlier work')&&document.querySelector('.gm-final-status .subline').textContent==='Read-only current strategy draft status.'"),"pending draft and latest-work status wording separate (EN)");
 // Previously displayed draft is not proof of a new ACCEPTED_CURRENT status.
 await evaluate(clickDraft);await until("window.pair.drafts.length===1","initial draft requested");
 await resolveDraft(0,"Old displayed draft");await until(draftIdle,"initial draft resolved");check(await shown("Old displayed draft"),"initial approved draft shown");
 await evaluate(clickStatus);await until("window.pair.statuses.length===1","status requested");
 await resolveStatus(0,"ACCEPTED_CURRENT");await until(statusIdle+"&&window.pair.drafts.length===2","fresh current status schedules a fresh reader");
 check(!await shown("Old displayed draft"),"fresh ACCEPTED_CURRENT removes displayed old draft before fresh answer");
 await resolveDraft(1,"Fresh approved draft");await until(draftIdle,"fresh reader resolved");check(await shown("Fresh approved draft"),"only newly read draft appears");
 // Old pending draft with a later status must be invalidated, even if no
 // content has reached the panel. The first promise returns deliberately last.
 await evaluate(clickDraft);await until("window.pair.drafts.length===3","old pending draft started");
 await evaluate(clickStatus);await until("window.pair.statuses.length===2","second status requested");
 await resolveStatus(1,"ACCEPTED_CURRENT");await until(statusIdle+"&&window.pair.drafts.length===4","pending old draft replaced by fresh reader");
 await resolveDraft(3,"Newer approved draft");await until(draftIdle,"newer draft rendered");
 await resolveDraft(2,"Late stale draft");await paint();
 check(await shown("Newer approved draft")&&!await shown("Late stale draft"),"late old response cannot overwrite fresh draft");
 // Historical display can still be authorized by a newly executed reader.
 await evaluate(clickStatus);await until("window.pair.statuses.length===3","historical status requested");
 await resolveStatus(2,"ACCEPTED_STALE");await until(statusIdle+"&&window.pair.drafts.length===5","historical status requires fresh reader");
 check(!await shown("Newer approved draft"),"historical status does not retain stale display implicitly");
 await resolveDraft(4,"Independently accepted historical draft");await until(draftIdle,"historical reader resolved");check(await shown("Independently accepted historical draft"),"independent historical reader can display");
 check(await evaluate("document.querySelector('.gm-customer-draft .subline').textContent.includes('may come from earlier work')"),"approved draft explicitly may be historical (EN)");
 await evaluate("[...document.querySelectorAll('.lang button')].find(b=>b.textContent==='TR').click()");
 check(await evaluate("document.querySelector('.gm-customer-draft .subline').textContent.includes('Önceki çalışmaya ait olabilir.')&&document.querySelector('.gm-final-status .subline').textContent==='Güncel strateji taslağının salt okunur durumu.'"),"independent draft and latest-work status wording separate (TR)");
 // Unavailable status fails closed; a late old reader cannot repopulate it.
 await evaluate(clickDraft);await until("window.pair.drafts.length===6","old final race draft requested");
 await evaluate(clickStatus);await until("window.pair.statuses.length===4","unavailable status requested");
 await resolveStatus(3,null);await until(statusIdle+"&&"+draftIdle,"unavailable status invalidates pending draft");
 await resolveDraft(5,"Rejected late draft");await paint();
 check(!await shown("Rejected late draft")&&await evaluate("window.pair.drafts.length===6"),"unavailable status denies stale pending result and no automatic read");
 check(await evaluate("document.querySelector('.gm-customer-draft .subline').textContent.includes('Taslak önceki çalışmaya ait olabilir.')"),"pending draft explicitly may be historical (TR)");
 check(outside.length===0,"no external network request");
 console.log(JSON.stringify({actualCustomerPanel:true,gmDraftStatusPair:true,checks,externalRequests:outside.length}));
}finally{
 try{await send("Browser.close")}catch{}chrome.kill();await closed.catch(()=>{});server.close();rmSync(profile,{recursive:true,force:true});
}
