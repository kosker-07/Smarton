// Dedicated fixture Chromium proof over CDP pipe, never a real identity.
import {spawn} from "node:child_process";
import {once} from "node:events";
import assert from "node:assert/strict";

const [binary,profile,customerPort,issuerPort,pins]=process.argv.slice(2);
const names=["smarton.localhost","smarton-owner-idp.localhost"];
const ports={"smarton.localhost":customerPort,"smarton-owner-idp.localhost":issuerPort};
const urlFor=name=>new URL("https://"+name+":"+ports[name]+"/").href;
assert(binary&&profile&&customerPort!==issuerPort&&Object.values(ports).every(p=>/^\d{1,5}$/.test(p)&&Number(p)>0&&Number(p)<65536));
assert(/^[A-Za-z0-9+/]{43}=,[A-Za-z0-9+/]{43}=$/.test(pins));
// Like the previously accepted SMARTon customer-panel CDP harness, use
// remote debugging pipe instead of unreliable one-shot dump-dom.
const chrome=spawn(binary,["--headless","--remote-debugging-pipe","--user-data-dir="+profile,
  "--no-first-run","--disable-background-networking","--disable-component-update","--disable-sync",
  "--no-proxy-server","--disable-dev-shm-usage","--ignore-certificate-errors-spki-list="+pins,
  "--host-resolver-rules=MAP smarton.localhost 127.0.0.1, MAP smarton-owner-idp.localhost 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
  "about:blank"],{stdio:["ignore","ignore","pipe","pipe","pipe"]});
const closed=once(chrome,"close");
let sessionId,seq=0,buffer="",exited=false,phase="launch";
const pending=new Map(),responses=[],failures=[],outside=[];
const stderr={dbus:0,sandbox:0,ssl:0,process:0,other:0};
const increment=(obj,key)=>{obj[key]=Math.min(100,(obj[key]||0)+1)};
let stderrTail="";
chrome.stderr.setEncoding("utf8").on("data",chunk=>{
  const lines=(stderrTail+chunk).split("\n");stderrTail=lines.pop().slice(-2048);
  for(const line of lines){
    let key=/dbus|UPower/i.test(line)?"dbus":/sandbox/i.test(line)?"sandbox":/ssl|certificate|handshake/i.test(line)?"ssl":/crash|process|fatal/i.test(line)?"process":"other";
    increment(stderr,key);
  }
});
const category=error=>typeof error==="string"&&/^net::ERR_[A-Z0-9_]+$/.test(error)?error:"other";
chrome.on("error",()=>{exited=true;});
chrome.on("exit",()=>{exited=true;for(const [id,cb] of pending){cb({error:{message:"browser exited"}});pending.delete(id);}});
chrome.stdio[3].on("error",()=>{exited=true;});
chrome.stdio[4].on("error",()=>{exited=true;});
chrome.stdio[4].setEncoding("utf8").on("data",chunk=>{
  buffer+=chunk;
  if(buffer.length>2*1024*1024){chrome.kill();return}
  const frames=buffer.split("\0");buffer=frames.pop();
  for(const frame of frames){
    if(!frame)continue;
    const msg=JSON.parse(frame);
    if(msg.sessionId===sessionId&&msg.method==="Network.requestWillBeSent"){
      const url=msg.params.request.url;
      if(/^https?:/.test(url)&&!names.some(name=>url.startsWith(urlFor(name))))outside.push(true);
    }
    if(msg.sessionId===sessionId&&msg.method==="Network.responseReceived"&&msg.params.type==="Document"){
      const r=msg.params.response;responses.push({url:r.url,status:r.status,subject:r.securityDetails?.subjectName??null});
    }
    if(msg.sessionId===sessionId&&msg.method==="Network.loadingFailed")failures.push(category(msg.params.errorText));
    if(msg.id&&pending.has(msg.id)){pending.get(msg.id)(msg);pending.delete(msg.id);}
  }
});
function send(method,params={},sid=sessionId){
  if(exited) return Promise.reject(new Error("browser exited"));
  return new Promise((resolve,reject)=>{
    const id=++seq,timer=setTimeout(()=>{pending.delete(id);reject(new Error("CDP timeout"));},method==="Browser.getVersion"?25000:10000);
    pending.set(id,msg=>{clearTimeout(timer);msg.error?reject(new Error("CDP error")):resolve(msg.result)});
    chrome.stdio[3].write(JSON.stringify({id,...(sid?{sessionId:sid}:{}),method,params})+"\0");
  });
}
async function evaluate(expression){
  const r=await send("Runtime.evaluate",{expression,returnByValue:true});
  if(r.exceptionDetails)throw new Error("script error");
  return r.result.value;
}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const cases=[];
try{
  phase="browser-version";await send("Browser.getVersion");
  phase="target";const target=await send("Target.createTarget",{url:"about:blank"});
  const attach=await send("Target.attachToTarget",{targetId:target.targetId,flatten:true});
  sessionId=attach.sessionId;
  await send("Page.enable");await send("Runtime.enable");await send("Network.enable");
  await send("Network.setCacheDisabled",{cacheDisabled:true});
  for(const name of names){
    phase="navigate-"+name;
    const url=urlFor(name);
    const responseStart=responses.length;
    const nav=await send("Page.navigate",{url});
    if(nav.errorText){failures.push(category(nav.errorText));throw new Error("navigation failed")}
    phase="dom-"+name;
    const end=Date.now()+12000;
    let observed=null;
    while(Date.now()<end){
      try{
        const value=await evaluate("({url:location.href,ready:document.readyState,body:document.body?.textContent??null})");
        if(value?.url===url&&value.ready==="complete"&&value.body==="exact-fixture-"+name){observed=value;break}
      }catch(e){if(exited)throw e;}
      await delay(50);
    }
    assert(observed,"exact fresh DOM not observed");
    assert(responses.slice(responseStart).some(r=>r.url===url&&r.status===200&&r.subject===name),"exact HTTPS response/cert missing");
    cases.push({host:name,dom:true,httpsStatus:200,certificateSubjectMatches:true});
  }
  assert(outside.length===0,"unexpected outside request");
  phase="complete";
  console.log(JSON.stringify({cases,outsideRequests:0,actualChromium:true}));
}catch{
  // Only bounded categories; no raw browser logs, certificate material,
  // URLs, environment, key values, or arbitrary response bodies.
  console.error(JSON.stringify({phase,stderrCategories:stderr,browserExited:exited,
      documentsSeen:responses.length,outsideRequests:outside.length,networkFailureCategories:[...new Set(failures)].slice(0,12)}));
  process.exitCode=1;
}finally{
  if(!exited)chrome.kill("SIGTERM");
  for(const [id,cb] of pending){cb({error:{message:"closed"}});pending.delete(id);}
  await Promise.race([closed,delay(3000)]);
  if(!exited)chrome.kill("SIGKILL");
}

