// Run on the public GitHub-hosted browser job after app.py --build.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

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
async function open(width,height) {
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  const url = pathToFileURL(html).href;
  const reply = await send('Page.navigate',{url});
  assert(!reply.errorText);
  for (let i=0;i<90;i++) {
    await paint();
    if (await evaluate(`document.readyState==='complete' && location.href===${JSON.stringify(url)}
      && document.querySelector('#case')?.options.length===7 && !!document.querySelector('#outcome[data-tone]')`)) return;
  }
  assert.fail('Dashboard did not initialize');
}
async function keyboard(width,height) {
  const order = ['.skip','nav a[href="#strategy"]','nav a[href="#activity"]','nav a[href="#channels"]',
    'nav a[href="#report"]','#case','#run','#report summary','#export','footer summary'];
  const focused = [];
  for (const selector of order) {
    for (const type of ['keyDown','keyUp'])
      await send('Input.dispatchKeyEvent',{type,key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
    await paint();
    assert(await evaluate(`(() => {
      const el=document.activeElement, r=el.getBoundingClientRect(), s=getComputedStyle(el);
      return el.matches('${selector}:focus-visible') && s.outlineStyle==='solid' &&
        parseFloat(s.outlineWidth)>=3 && r.left>=6 && r.right<=innerWidth-6 &&
        r.bottom>0 && r.top<innerHeight && s.transitionDuration==='0s' &&
        (!el.matches('.skip') || (r.top>=6 && r.bottom<=innerHeight-6));
    })()`), 'Keyboard focus: '+selector);
    if ([1440,390].includes(width) && ['.skip','#run'].includes(selector)) {
      const name = selector.slice(1);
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
  return {tabs:order.length,focused};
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
async function capture(width) {
  await evaluate('scrollTo(0,0)');
  await paint();
  const height = await evaluate('document.documentElement.scrollHeight');
  const {data} = await send('Page.captureScreenshot',{
    captureBeyondViewport:true,clip:{x:0,y:0,width,height,scale:1}
  });
  const png = Buffer.from(data,'base64');
  assert.equal(png.readUInt32BE(16),width);
  assert.equal(png.readUInt32BE(20),height);
  writeFileSync(`shots/panel-${width}.png`,png);
  return {height,sha256:hash(png)};
}
// Compare text with the pixels underneath it. Keep the page's CSP in force.
async function contrast(width,height,selector='body') {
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
  assert(samples.length>(full?20:0), `Missing visible text: ${selector}`);
  await paint();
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
  return {rectangles:samples.length,minimum:Math.floor(result.min*100)/100};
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
  for (const [width,height] of [[1440,900],[1024,768],[820,1180],[768,1024],[320,780],[390,844]]) {
    console.log(`Rendering ${width}×${height}`);
    await open(width,height);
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
    const captureResult = await capture(width);
    const contrastResult = await contrast(width,captureResult.height);
    const {tabs,focused} = await keyboard(width,height);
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
