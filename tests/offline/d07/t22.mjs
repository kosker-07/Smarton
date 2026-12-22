// Node 22, Chromium over a private pipe. Run from the repository root.
import assert from 'node:assert/strict';
import {spawn, execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync, rmSync, writeFileSync, readFileSync} from 'node:fs';
import {homedir} from 'node:os';
import {pathToFileURL} from 'node:url';

const base = '9fa2d838ae74e5f31897bb427334a45368d963f3';
execFileSync('git', ['diff', '--exit-code', base, '--', 'index.html']);
const profile = mkdtempSync(`${import.meta.dirname}/profile-`);
const chrome = spawn(`${homedir()}/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome`, [
  '--headless', '--remote-debugging-pipe', `--user-data-dir=${profile}`, '--no-first-run',
  '--disable-background-networking', '--disable-component-update', '--disable-sync',
  '--host-resolver-rules=MAP * ~NOTFOUND', 'about:blank'
], {stdio: ['ignore','ignore','ignore','pipe','pipe']});
const closed = once(chrome, 'close');
let pending = '', id = 0, sessionId;
const calls = new Map();
chrome.stdio[4].setEncoding('utf8').on('data', data => {
  const packets = (pending + data).split('\0');
  pending = packets.pop();
  for (const packet of packets) {
    const msg = JSON.parse(packet);
    calls.get(msg.id)?.(msg);
    calls.delete(msg.id);
  }
});
function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(method)), 10000);
    calls.set(++id, msg => {
      clearTimeout(timer);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    });
    chrome.stdio[3].write(JSON.stringify({id, sessionId, method, params}) + '\0');
  });
}
async function evaluate(expression) {
  const response = await send('Runtime.evaluate', {expression, awaitPromise:true, returnByValue:true});
  assert(!response.exceptionDetails, response.exceptionDetails?.exception?.description);
  return response.result.value;
}
const paint = () => evaluate('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r(true))))');
async function open(file) {
  const url = pathToFileURL(file).href;
  const result = await send('Page.navigate', {url});
  assert(!result.errorText);
  for (let i=0; i<100; i++) {
    await paint();
    if (await evaluate(`location.href===${JSON.stringify(url)} && document.readyState==='complete' && !!document.querySelector('h1')`)) return;
  }
  assert.fail(file);
}
async function shot(name, width, height) {
  const path = `${import.meta.dirname}/${name}-${width}.png`;
  const png = Buffer.from((await send('Page.captureScreenshot')).data, 'base64');
  assert.equal(png.readUInt32BE(16), width);
  assert.equal(png.readUInt32BE(20), height);
  if (process.argv.includes('--capture')) writeFileSync(path, png);
  else assert(png.equals(readFileSync(path)), `Changed rendering: ${name}-${width}`);
}
async function key(code, shift = false) {
  const windowsVirtualKeyCode = {Tab:9, Enter:13, Space:32}[code];
  for (const type of ['keyDown','keyUp']) {
    await send('Input.dispatchKeyEvent', {type, code, key:code==='Space'?' ':code,
      windowsVirtualKeyCode, modifiers:shift?8:0,
      text:type==='keyDown'?({Enter:'\r',Space:' '}[code] || ''):''});
  }
  await paint();
}
async function focus(selector) {
  if (selector==='.skip') {
    const bounds=await evaluate(`(() => {
      const {left,top,right,bottom}=document.activeElement.getBoundingClientRect();
      return {left,top,right,bottom,width:document.documentElement.clientWidth,height:innerHeight};
    })()`);
    console.log('skip focus',bounds);
    assert(bounds.top>=6 && bounds.bottom<=bounds.height-6 && bounds.right<=bounds.width-6);
  }
  assert(await evaluate(`(() => {
    const el=document.activeElement, style=getComputedStyle(el), r=el.getBoundingClientRect();
    return el.matches('${selector}:focus-visible') && style.outlineStyle==='solid' &&
      parseFloat(style.outlineWidth)>=3 && r.left>=6 && r.right<=innerWidth-6 &&
      r.top<innerHeight && r.bottom>0 && style.transitionDuration==='0s';
  })()`), `focus: ${selector}`);
  if (selector==='.skip' || selector==='.primary') await contrast(selector);
}

// Measure foreground against actual composited glass, with glyphs temporarily transparent.
async function contrast(selector='body') {
  const boxes = await evaluate(`(() => {
    const boxes=[];
    const root=document.querySelector('${selector}');
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
    while(walker.nextNode()) {
      const n=walker.currentNode;
      if(!n.textContent.trim()) continue;
      const range=document.createRange(); range.selectNodeContents(n);
      const color=getComputedStyle(n.parentElement).color.match(/\\d+/g).map(Number);
      for(const r of range.getClientRects()) if(r.bottom>0 && r.top<innerHeight)
        boxes.push([r.x,Math.max(0,r.y),r.right,Math.min(innerHeight,r.bottom),color]);
    }
    document.body.style.webkitTextFillColor='transparent';
    for (const el of document.querySelectorAll('.skip,header *,nav a,main *')) {
      if (getComputedStyle(el).webkitTextFillColor !== 'rgba(0, 0, 0, 0)')
        throw Error('Background sample still contains text: '+el.tagName);
    }
    return boxes;
  })()`);
  await paint();
  const {data} = await send('Page.captureScreenshot');
  const ratio = await evaluate(`(async()=>{
    const bytes=Uint8Array.from(atob('${data}'),c=>c.charCodeAt(0));
    const img=await createImageBitmap(new Blob([bytes],{type:'image/png'}));
    const ctx=new OffscreenCanvas(img.width,img.height).getContext('2d');
    ctx.drawImage(img,0,0);
    const pixels=ctx.getImageData(0,0,img.width,img.height).data;
    const linear=Array.from({length:256},(_,i)=>i<=10?i/3294.6:((i/255+.055)/1.055)**2.4);
    const lum=([r,g,b])=>.05+.2126*linear[r]+.7152*linear[g]+.0722*linear[b];
    let min=Infinity;
    for(const [left,top,right,bottom,color] of ${JSON.stringify(boxes)}) {
      for(let y=Math.ceil(top);y<bottom;y++) for(let x=Math.ceil(left);x<right;x++) {
        const offset=4*(y*img.width+x);
        // WCAG uses the lighter luminance first, including light labels on dark fills.
        const bg=lum(pixels.subarray(offset,offset+3)), fg=lum(color);
        min=Math.min(min,Math.max(bg,fg)/Math.min(bg,fg));
      }
    }
    document.body.style.removeProperty('-webkit-text-fill-color');
    return min;
  })()`);
  console.log(selector,'text rectangles', boxes.length, 'minimum contrast', ratio);
  assert(boxes.length && Number.isFinite(ratio) && ratio>=4.5);
  return boxes.length;
}

async function grid(width) {
  await send('Emulation.setDeviceMetricsOverride',{width,height:900,deviceScaleFactor:1,mobile:false});
  await open('internal/shell/index.html');
  for (const expanded of [false,true]) {
    const result=await evaluate(`(() => {
      document.querySelector('details').open=${expanded};
      const rect=s=>document.querySelector(s).getBoundingClientRect();
      const [header,nav,lead,a,b,c,d]=['header','nav','.lead','#strategy','#activity','#channels','#report'].map(rect);
      const stacked=matchMedia('(max-width: 831px)').matches;
      const columns=stacked ? [lead,a,b,c,d] : [lead,a,c];
      const right=stacked ? columns : [lead,b,d];
      const gaps=stacked ? [lead.top-nav.bottom,b.top-a.bottom,c.top-b.bottom,d.top-c.bottom]
        : [lead.left-nav.right,b.left-a.right,d.left-c.right,c.top-a.bottom,d.top-b.bottom];
      gaps.push(nav.top-header.bottom,a.top-lead.bottom);
      const aligned=header.left===nav.left && columns.every(r=>r.left===lead.left) &&
        right.every(r=>r.right===header.right) && (stacked ? nav.right===header.right :
        nav.top===lead.top && a.right===c.right && b.left===d.left && a.top===b.top && c.top===d.top);
      const range=document.createRange();
      range.selectNodeContents(document.querySelector('h1'));
      const lines=Array.from(range.getClientRects(),r=>Math.round(r.width));
      const overflow=[...document.querySelectorAll('.glass,h1,h2,p,a,summary')].filter(el=>
        el.scrollWidth>el.clientWidth || el.scrollHeight>el.clientHeight).map(el=>el.tagName);
      const textAligned=rect('header p').left===rect('header strong').left &&
        [...document.querySelectorAll('main .glass')].every(panel=>{
          const x=panel.querySelector('h1,h2').getBoundingClientRect().left;
          return [...panel.querySelectorAll('p,b,summary,a')].every(el=>!el.getClientRects().length || el.getBoundingClientRect().left===x);
        });
      return {aligned,textAligned,gaps,lines,overflow,inset:rect('h1').left-rect('#strategy h2').left};
    })()`);
    console.log('T22 grid',width,expanded,result);
    assert(result.aligned && result.inset===0 && result.gaps.every(g=>g===16));
    assert(result.textAligned);
    assert.deepEqual(result.overflow,[]);
  }
}

async function check(width, height) {
  console.log('T22', width, height);
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
  await send('Emulation.setEmulatedMedia',{features:[]});
  await open('index.html');
  await shot('before',width,height);
  const shell='internal/shell/index.html';
  await open(shell);
  await shot('after',width,height);
  // Reproduce the contrast checker's inline stylesheet mechanism without
  // changing the page policy. Report whether the foreground stayed visible.
  console.log('T22 inline style probe', await evaluate(`(() => {
    const link=document.querySelector('nav a');
    const fill=()=>getComputedStyle(link).webkitTextFillColor;
    const before=fill();
    const style=document.createElement('style');
    style.textContent='*{color:transparent!important;-webkit-text-fill-color:transparent!important}';
    document.head.appendChild(style);
    const result={before,after:fill(),sheetLoaded:!!style.sheet};
    style.remove();
    return result;
  })()`));
  const checkPanels = async () => assert(await evaluate(`(() => {
    const panels=Array.from(document.querySelectorAll('main > *'),el=>el.getBoundingClientRect());
    return panels.length>1 && panels.every((a,i)=>panels.slice(i+1).every(b=>
      a.right<=b.left || b.right<=a.left || a.bottom<=b.top || b.bottom<=a.top));
  })()`), 'Overlapping dashboard panels');
  await checkPanels();
  assert(await evaluate(`document.documentElement.scrollWidth===document.documentElement.clientWidth &&
    [...document.querySelectorAll('a,summary')].every(el=>el.offsetHeight>=44 && el.offsetWidth>=44)`));
  const order=['.skip', ...['strategy','activity','channels','report'].map(id=>`nav a[href="#${id}"]`), '.primary','summary'];
  for (const selector of order) { await key('Tab'); await focus(selector); }
  await key('Space');
  assert(await evaluate('document.querySelector("details").open'));
  await checkPanels();
  const pageHeight=await evaluate('document.documentElement.scrollHeight');
  let rectangles=0;
  for(let y=0;y<pageHeight;y+=height) {
    await evaluate(`scrollTo(0,${y})`);
    await paint();
    rectangles+=await contrast();
  }
  assert(rectangles>=18);
  await key('Space');
  assert(!await evaluate('document.querySelector("details").open'));
  for (const selector of order.slice(0,-1).reverse()) { await key('Tab',true); await focus(selector); }
  for (const [index,target] of ['overview','strategy','activity','channels','report','activity'].entries()) {
    if (index) {
      await open(shell);
      for(let i=0;i<=index;i++) await key('Tab');
    }
    await key('Enter');
    await focus(`#${target}`);
  }
  await open(shell);
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  // The reference SVG has fixed rotations. Check those matrices before and after hover.
  const artwork=`[...document.querySelectorAll('.motifs [transform]')].map(el=>getComputedStyle(el).transform)`;
  const rotations=await evaluate(artwork);
  const point=await evaluate(`(() => {const r=document.querySelector('.primary').getBoundingClientRect();
    return {x:r.x+r.width/2,y:r.y+r.height/2};})()`);
  await send('Input.dispatchMouseEvent',{type:'mouseMoved',...point});
  await paint();
  assert(await evaluate(`matchMedia('(prefers-reduced-motion: reduce)').matches &&
    !!document.querySelector('.primary:hover') && document.getAnimations().length===0 &&
    [...document.querySelectorAll('body *')].every(el=>getComputedStyle(el).transitionDuration==='0s' &&
      (el.matches('.motifs [transform]') || getComputedStyle(el).transform==='none'))`));
  assert.deepEqual(await evaluate(artwork),rotations);
  await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:0,y:0});
  console.log('PASS',width);
}
try {
  const {targetId}=await send('Target.createTarget',{url:'about:blank'});
  ({sessionId}=await send('Target.attachToTarget',{targetId,flatten:true}));
  await send('Network.enable');
  await send('Network.setBlockedURLs',{urls:['http:*','https:*','ws:*','wss:*']});
  await send('Page.bringToFront');
  for (const size of [[1440,900],[390,844]]) await check(...size);
  for (const width of [320,390,768,820,831,832,1024,1440]) await grid(width);
} finally {
  chrome.kill();
  await closed;
  // Chromium helpers can finish a profile write just after the parent exits.
  rmSync(profile,{recursive:true,force:true,maxRetries:4});
}
