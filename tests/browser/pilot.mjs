// Run on the public GitHub-hosted browser job after app.py --build.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {findings,measureDashboard} from '../offline/d07/dashboard.mjs';

const hash = data => createHash('sha256').update(data).digest('hex');
const read = name => JSON.parse(readFileSync(name, 'utf8'));
const html = 'SMARTon.html';
const expected = read('decisions.json');
const manifest = read('manifest.json');
const sha = execFileSync('git', ['rev-parse', 'HEAD'], {encoding:'utf8'}).trim();
assert.equal(hash(readFileSync(html)), manifest[html]);
assert.equal(hash(readFileSync('decisions.json')), manifest['decisions.json']);
assert.equal(Object.keys(expected).length, 7);
mkdirSync('shots');
const profile = mkdtempSync(join(tmpdir(), 'pilot-chrome-'));
const chrome = spawn(process.env.CHROME_PATH, [
  '--headless', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
  '--disable-background-networking', '--disable-component-update', '--disable-sync',
  '--no-first-run', '--host-resolver-rules=MAP * ~NOTFOUND', 'about:blank'
], {stdio:['ignore','ignore','inherit','pipe','pipe']});
const closed = once(chrome, 'close');
let sessionId, sequence = 0, pending = '', networkCalls = 0;
const waiting = new Map();
chrome.stdio[4].setEncoding('utf8').on('data', chunk => {
  const packets = (pending + chunk).split('\0');
  pending = packets.pop();
  for (const packet of packets) {
    const msg = JSON.parse(packet);
    if (msg.method === 'Network.requestWillBeSent' && /^(https?|wss?):/.test(msg.params.request.url))
      networkCalls++;
    waiting.get(msg.id)?.(msg);
    waiting.delete(msg.id);
  }
});
function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    // Hosted Chrome can spend more than 15s starting on a fresh image.
    const limit = method === 'Browser.getVersion' ? 60000 : 15000;
    const timeout = setTimeout(() => reject(Error(method + ' timeout')), limit);
    waiting.set(id, msg => {
      clearTimeout(timeout);
      if (msg.error) reject(Error(msg.error.message));
      else resolve(msg.result);
    });
    chrome.stdio[3].write(JSON.stringify({id,sessionId,method,params}) + '\0');
  });
}
async function evaluate(expression) {
  const reply = await send('Runtime.evaluate', {expression, awaitPromise:true, returnByValue:true});
  assert(!reply.exceptionDetails, reply.exceptionDetails?.exception?.description);
  return reply.result.value;
}
const paint = () => evaluate('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r(true))))');
async function open(width,height,panel=true) {
  await send('Page.navigate',{url:'about:blank'});
  await paint();
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  const url = pathToFileURL(panel?html:'internal/shell/index.html').href;
  const reply = await send('Page.navigate',{url});
  assert(!reply.errorText);
  for (let i=0;i<90;i++) {
    await paint();
    if (await evaluate(`document.readyState==='complete' && location.href===${JSON.stringify(url)}
      && !!document.querySelector('h1') && (!${panel} ||
        (document.querySelector('#case')?.options.length===7 && !!document.querySelector('#outcome[data-tone]')))`)) return;
  }
  assert.fail('Dashboard did not initialize');
}
async function key(code,shift=false) {
  for (const type of ['keyDown','keyUp'])
    await send('Input.dispatchKeyEvent',{type,code,key:code==='Space'?' ':code,modifiers:shift?8:0,
      windowsVirtualKeyCode:{Tab:9,Enter:13,Space:32}[code],
      text:type==='keyDown'?({Enter:'\r',Space:' '}[code]||''):''});
  await paint();
}
async function keyboard(width,height,panel=true) {
  const order = ['.skip','nav a[href="#strategy"]','nav a[href="#activity"]','nav a[href="#channels"]',
    'nav a[href="#report"]',...(panel?['#case','#run','#report summary','#export','footer summary']:
      ['.primary','#activity summary'])];
  const focused = [];
  const walk=[];
  for (const [i,selector] of [...order,...order.slice(0,-1).reverse()].entries()) {
    const reverse=i>=order.length;
    await key('Tab',reverse);
    assert(await evaluate(`(() => {
      const el=document.activeElement, r=el.getBoundingClientRect(), s=getComputedStyle(el);
      return el.matches('${selector}:focus-visible') && s.outlineStyle==='solid' &&
        parseFloat(s.outlineWidth)>=3 && r.left>=6 && r.right<=innerWidth-6 &&
        r.bottom>0 && r.top<innerHeight && s.transitionDuration==='0s' &&
        (!el.matches('.skip') || (r.top>=6 && r.bottom<=innerHeight-6));
    })()`), 'Keyboard focus: '+selector);
    const bounds=await evaluate(`(() => {
      const {left,top,right,bottom}=document.activeElement.getBoundingClientRect();
      return [left,top,right,bottom];
    })()`);
    walk.push({selector,reverse,bounds});
    if (!reverse && selector.endsWith('summary')) {
      for (const state of [true,false]) {
        await key('Space');
        assert.equal(await evaluate('document.activeElement.closest("details").open'),state);
      }
    }
    if (!reverse && [1440,390].includes(width) && ['.skip','#run','.primary'].includes(selector)) {
      const name = (panel?'':'shell-')+selector.slice(1);
      const {data} = await send('Page.captureScreenshot');
      const png = Buffer.from(data,'base64');
      assert.equal(png.readUInt32BE(16),width);
      assert.equal(png.readUInt32BE(20),height);
      writeFileSync(`shots/focus-${name}-${width}.png`,png);
      const sample = await contrast(width,height,selector);
      focused.push({name,sha256:hash(png),...sample});
      assert(await evaluate(`document.activeElement.matches('${selector}:focus-visible')`));
    }
  }
  await key('Enter');
  assert(await evaluate(`document.activeElement.matches('#overview:focus-visible')`),'skip destination');
  return {tabs:order.length,focused,walk};
}
async function scenarios(width) {
  const cases = [];
  for (const [name, run] of Object.entries(expected)) {
    const result = await evaluate(`(() => {
      const get = id=>document.getElementById(id);
      const choice = get('case');
      choice.value=${JSON.stringify(name)};
      choice.dispatchEvent(new Event('change'));
      get('run').click();
      const panels=[...document.querySelectorAll('main > *')].map(n=>n.getBoundingClientRect());
      const overlap=panels.some((a,i)=>panels.slice(i+1).some(b=>
        a.right>b.left && b.right>a.left && a.bottom>b.top && b.bottom>a.top));
      return {scenario:choice.value,tone:get('outcome').dataset.tone,rows:get('sources').children.length,
        steps:get('steps').children.length, reason:get('reason').innerText, exportReady:!get('export').disabled,
        overflow:document.documentElement.scrollWidth>document.documentElement.clientWidth, overlap,
        small:[...document.querySelectorAll('a,button,select,summary')].filter(n=>
          n.offsetHeight<44 || n.offsetWidth<44).map(n=>n.id||n.nodeName)};
    })()`);
    assert.equal(result.scenario,name);
    assert.equal(result.tone,run.status==='DRY_RUN_READY'?'pass':'stop');
    assert.equal(result.rows,run.metrics.length);
    assert.equal(result.steps,5);
    assert(result.exportReady && result.reason && !result.overflow && !result.overlap,
      `${width} ${name}: ${JSON.stringify(result)}`);
    assert.deepEqual(result.small,[]);
    cases.push([name,result.tone,result.rows]);
  }
  return cases;
}
async function capture(width,name='panel') {
  await evaluate('scrollTo(0,0)');
  await paint();
  const height = await evaluate('document.documentElement.scrollHeight');
  const {data} = await send('Page.captureScreenshot',{
    captureBeyondViewport:true,clip:{x:0,y:0,width,height,scale:1}
  });
  const png = Buffer.from(data,'base64');
  assert.equal(png.readUInt32BE(16),width);
  assert.equal(png.readUInt32BE(20),height);
  writeFileSync(`shots/${name}-${width}.png`,png);
  return {height,sha256:hash(png)};
}
// Compare text with the pixels underneath it. Keep the page's CSP in force.
async function contrast(width,height,selector='body') {
  const geometry=`[...document.querySelectorAll('header,nav,main,.glass,a,button,summary')].map(el=>{
    const {x,y,width,height}=el.getBoundingClientRect();return [x,y,width,height];
  })`;
  const before=await evaluate(geometry);
  const samples = await evaluate(`(() => {
    const samples=[];
    const walker=document.createTreeWalker(document.querySelector('${selector}'),NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node=walker.currentNode, el=node.parentElement;
      if (!node.textContent.trim() || el.closest('script,svg,select') ||
          !el.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true})) continue;
      const range=document.createRange();
      range.selectNodeContents(node);
      const rgb=getComputedStyle(el).color.match(/\\d+/g).slice(0,3).map(Number);
      for (const r of range.getClientRects()) if (r.width && r.height && r.bottom>0)
        samples.push([r.left,r.top,r.right,r.bottom,rgb,el.id||el.tagName,node.textContent.trim().slice(0,24)]);
    }
    for (const el of document.querySelectorAll('body,body *')) {
      if (el instanceof HTMLElement) el.style.webkitTextFillColor='transparent';
    }
    for (const el of document.querySelectorAll('.skip,main *,header *,nav *'))
      if (el instanceof HTMLElement && getComputedStyle(el).webkitTextFillColor!=='rgba(0, 0, 0, 0)')
        throw Error('Foreground still visible: '+el.tagName);
    return samples;
  })()`);
  const full = selector==='body';
  assert(samples.length>=(full?(await evaluate(`!!document.querySelector('#case')`)?21:18):1),
    `Missing visible text: ${selector} (${samples.length})`);
  await paint();
  assert.deepEqual(await evaluate(geometry),before,'Text suppression changed geometry');
  const {data} = await send('Page.captureScreenshot',full?{
    captureBeyondViewport:true,clip:{x:0,y:0,width,height,scale:1}
  }:{});
  const result = await evaluate(`(async()=>{
    const bytes=Uint8Array.from(atob('${data}'),c=>c.charCodeAt(0));
    const img=await createImageBitmap(new Blob([bytes],{type:'image/png'}));
    const ctx=new OffscreenCanvas(img.width,img.height).getContext('2d');
    ctx.drawImage(img,0,0);
    const pixels=ctx.getImageData(0,0,img.width,img.height).data;
    const lin=Array.from({length:256},(_,i)=>i<=10?i/3294.6:((i/255+.055)/1.055)**2.4);
    const lum=([r,g,b])=>.05+.2126*lin[r]+.7152*lin[g]+.0722*lin[b];
    let min=Infinity,where;
    for(const [left,top,right,bottom,rgb,name,text] of ${JSON.stringify(samples)}) {
      const fg=lum(rgb);
      for(let y=Math.max(0,Math.ceil(top));y<Math.min(bottom,img.height);y++)
        for(let x=Math.max(0,Math.ceil(left));x<Math.min(right,img.width);x++){
          const offset=4*(y*img.width+x), bg=lum(pixels.subarray(offset,offset+3));
          const ratio=Math.max(bg/fg,fg/bg);
          if(ratio<min){min=ratio;where={name,text,rgb,x,y,bg:[...pixels.slice(offset,offset+3)]};}
        }
    }
    for (const el of document.querySelectorAll('body,body *'))
      if (el instanceof HTMLElement) el.style.removeProperty('-webkit-text-fill-color');
    return {min,where};
  })()`);
  assert(Number.isFinite(result.min) && result.min>=4.5, `Contrast ${width}: ${JSON.stringify(result)}`);
  assert.deepEqual(await evaluate(geometry),before,'Geometry changed after sampling');
  return {rectangles:samples.length,minimum:Math.floor(result.min*100)/100,where:result.where};
}

async function measure(panel) {
  await evaluate('scrollTo(0,0)');
  await paint();
  return evaluate(`(${measureDashboard.toString()})(${panel})`);
}
function verdict(result) {
  const failed=findings.filter(f=>result.checks[f.id]!==true).map(f=>f.id);
  return {status:failed.length?'FAIL':'PASS',failed};
}
async function hover() {
  const matrices=`[...document.querySelectorAll('.motifs [transform]')].map(el=>getComputedStyle(el).transform)`;
  const before=await evaluate(matrices);
  await evaluate(`document.querySelector('.primary').scrollIntoView({block:'center'})`);
  await paint();
  const point=await evaluate(`(() => {const r=document.querySelector('.primary').getBoundingClientRect();
    return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
  await send('Input.dispatchMouseEvent',{type:'mouseMoved',...point});
  await paint();
  assert(await evaluate(`matchMedia('(prefers-reduced-motion: reduce)').matches &&
    !!document.querySelector('.primary:hover') && document.getAnimations().length===0 &&
    [...document.querySelectorAll('body *')].every(el=>getComputedStyle(el).transitionDuration==='0s' &&
      (el.matches('.motifs [transform]') || getComputedStyle(el).transform==='none'))`),'reduced-motion hover');
  assert.deepEqual(await evaluate(matrices),before);
  await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:0,y:0});
  await evaluate('scrollTo(0,0)');
  await paint();
  return {animations:0,matrices:before,point};
}
async function destinations(width,height,panel) {
  const visited=[];
  const ids=['strategy','activity','channels','report'];
  if (!panel) ids.push('activity');
  for (const [index,id] of ids.entries()) {
    await open(width,height,panel);
    for (let i=0;i<index+2;i++) await key('Tab');
    await key('Enter');
    assert(await evaluate(`(() => {
      const el=document.activeElement,s=getComputedStyle(el),r=el.getBoundingClientRect();
      return el.matches('#${id}:focus-visible') && location.hash==='#${id}' &&
        s.outlineStyle==='solid' && parseFloat(s.outlineWidth)>=3 &&
        r.bottom>0 && r.top<innerHeight && r.left>=6 && r.right<=innerWidth-6;
    })()`),'Keyboard destination '+id);
    visited.push(id);
  }
  return visited;
}
async function dashboard(width,height,panel) {
  const target=panel?'panel':'shell';
  const detailed=[1440,390].includes(width);
  console.log(`Dashboard ${target} ${width}×${height}`);
  await open(width,height,panel);
  const policy=await evaluate(`document.querySelector('meta[http-equiv="Content-Security-Policy"]').content`);
  assert(policy.includes("default-src 'none'") && !policy.includes('unsafe-inline'));
  const closed=await measure(panel);
  const shot=await capture(width,target);
  const normal=await contrast(width,shot.height);
  const motion=await hover();
  const keys=await keyboard(width,height,panel);
  const visited=detailed?await destinations(width,height,panel):[];
  await open(width,height,panel);
  await evaluate(`document.querySelectorAll('details').forEach(el=>el.open=true)`);
  const expanded=await measure(panel);
  assert(!closed.expanded && expanded.expanded);
  const expandedHeight=await evaluate('document.documentElement.scrollHeight');
  const expandedContrast=await contrast(width,expandedHeight);
  const interaction={
    7: [normal,expandedContrast,...keys.focused].every(v=>v.minimum>=4.5 && v.rectangles>0) &&
      (!detailed || keys.focused.length===2),
    8: motion.animations===0 && keys.walk.length===2*keys.tabs-1,
    23: keys.walk.filter(step=>step.selector==='.skip').length===2 &&
      keys.walk.filter(step=>step.selector==='.skip').every(({bounds:[l,t,r,b]})=>
        l>=6 && t>=6 && r<=width-6 && b<=height-6)
  };
  const evaluateState = result => {
    assert.equal(result.policy,policy);
    assert.deepEqual(result.viewport,[width,height,1]);
    Object.assign(result.checks,interaction);
    assert.deepEqual(Object.keys(result.checks).map(Number),findings.map(f=>f.id));
    return Object.assign(result,verdict(result));
  };
  for (const state of [closed,expanded]) {
    evaluateState(state);
    assert.equal(state.status,'PASS',
      `${target} ${width} expanded=${state.expanded} FAIL ${state.failed} boxes=${JSON.stringify(state.boxes)}`);
  }
  let negative;
  if (detailed) {
    await open(width,height,panel);
    const pristine=evaluateState(await measure(panel));
    assert.deepEqual(pristine,closed,'Reopened clean page differs');
    const translation=await evaluate(`(() => {
      const a=document.querySelector('#strategy').getBoundingClientRect();
      const el=document.querySelector('#activity'), b=el.getBoundingClientRect();
      const dx=a.left-b.left+8,dy=a.top-b.top+8;
      el.style.transform='translate('+dx+'px,'+dy+'px)';
      return [dx,dy];
    })()`);
    const broken=evaluateState(await measure(panel));
    assert(broken.collision && broken.intersection.every(span=>span>0) &&
      broken.status==='FAIL' && [2,15].every(id=>broken.failed.includes(id)),
      `Collision escaped ${target} ${width}: ${JSON.stringify(broken.failed)}`);
    const brokenShot=await capture(width,'collision-'+target);
    assert.notEqual(brokenShot.sha256,shot.sha256);
    negative={translation,broken,shot:brokenShot};
    console.log(`Expected FAIL ${target} ${width} strategy/activity ${broken.failed}`);
    await open(width,height,panel);
    assert.deepEqual(evaluateState(await measure(panel)),closed,'Clean reopen after collision');
  }
  return {target,width,height,shot,closed,expanded,normal,expandedContrast,motion,keys,visited,negative};
}
async function download() {
  await evaluate('document.querySelector("#export").click()');
  const path = join(profile,'SMARTon-ads.json');
  for (let i=0;i<90;i++) {
    await paint();
    let file;
    try {file=read(path);} catch (e) {if (e.code==='ENOENT') continue; throw e;}
    assert.deepEqual(file.result,expected.ads);
    assert.deepEqual(file.sources,read('sources.json'));
    return hash(readFileSync(path));
  }
  assert.fail('Missing decision download');
}
try {
  const report = {sha,html:manifest[html],chrome:(await send('Browser.getVersion')).product,views:[]};
  const {targetId} = await send('Target.createTarget',{url:'about:blank'});
  ({sessionId}=await send('Target.attachToTarget',{targetId,flatten:true}));
  await send('Network.enable');
  await send('Emulation.setScrollbarsHidden',{hidden:true});
  await send('Network.setBlockedURLs',{urls:['http:*','https:*','ws:*','wss:*']});
  await send('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:profile});
  await send('Page.bringToFront');
  const profileSource='tests/offline/d07/dashboard.mjs';
  report.dashboard={name:'T22-dashboard-v1',findings,landing:{status:'FAIL',count:29},
    shellHead:'92881c055220f80330e2e4bc8b678c739510bd31',
    shellTree:execFileSync('git',['rev-parse','HEAD:internal/shell'],{encoding:'utf8'}).trim(),
    profileSha256:hash(readFileSync(profileSource)),shellHtml:hash(readFileSync('internal/shell/index.html')),
    shellCss:hash(readFileSync('internal/shell/shell.css')),surfaces:[],breakpoints:[]};
  assert.deepEqual(findings.map(f=>f.id),Array.from({length:29},(_,i)=>i+1));
  for (const width of [831,832]) for (const panel of [false,true]) {
    await open(width,900,panel);
    for (const expanded of [false,true]) {
      await evaluate(`document.querySelectorAll('details').forEach(el=>el.open=${expanded})`);
      const result=await measure(panel);
      const failed=Object.entries(result.checks).filter(([,ok])=>ok!==true).map(([id])=>id);
      assert.deepEqual(failed,[],`Breakpoint ${width} panel=${panel} expanded=${expanded}: ${failed}`);
      assert.equal(result.stacked,width===831);
      report.dashboard.breakpoints.push({width,panel,expanded,result});
    }
  }
  for (const [width,height] of [[1440,900],[1024,768],[820,1180],[768,1024],[320,780],[390,844]]) {
    const shell=await dashboard(width,height,false);
    const panel=await dashboard(width,height,true);
    report.dashboard.surfaces.push(shell,panel);
    await open(width,height,true);
    assert(await evaluate(`document.documentElement.lang==='en' &&
      document.querySelector('header mark').innerText.includes('Simulation') &&
      /autonomous/i.test(document.querySelector('header').textContent) &&
      /advertising/i.test(document.querySelector('header').textContent) &&
      /revenue/i.test(document.querySelector('header').textContent) &&
      document.querySelectorAll('.motifs svg').length===5 &&
      getComputedStyle(document.querySelector('.motifs')).visibility==='visible' &&
      document.querySelector('.motifs').getBoundingClientRect().width===innerWidth &&
      ['case','run','export'].every(id=>document.getElementById(id).offsetWidth>=44)`),
      'Simulation label, objectives, controls or background missing');
    const {shot:captureResult,normal:contrastResult,keys:{tabs,focused}}=panel;
    assert(await evaluate(`matchMedia('(prefers-reduced-motion: reduce)').matches &&
      document.getAnimations().length===0 &&
      [...document.querySelectorAll('a,summary,select,button')].every(el=>
        getComputedStyle(el).transitionDuration==='0s')`));
    const cases = await scenarios(width);
    report.views.push({width,height,tabs,cases,focused,capture:captureResult,contrast:contrastResult});
  }
  report.download = await download();
  assert.equal(networkCalls,0);
  report.networkCalls = networkCalls;
  writeFileSync('shots/browser.json',JSON.stringify(report,null,2)+'\n');
  for (const view of report.views)
    console.log(`::notice title=SMARTon browser ${view.width}::`+
      JSON.stringify({sha,html:report.html,view}));
} catch (error) {
  console.log('::error title=SMARTon browser::'+String(error.message).slice(0,600).replaceAll('\n',' '));
  throw error;
} finally {
  chrome.kill();
  await closed;
  rmSync(profile,{recursive:true,force:true,maxRetries:3});
}
