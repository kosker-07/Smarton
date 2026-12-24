import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.SMARTON_TEST_PLAYWRIGHT||'playwright-core');
const base=resolve(process.env.SMARTON_OWNER_FIXTURE_WEB||'web/customer');
const overlay=resolve(process.env.SMARTON_OWNER_OVERLAY_WEB||'web/customer');
const generation='a'.repeat(64), staleGen='b'.repeat(64),origin='https://owner-fixture.invalid';
const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNQcGgAAAFkAOHHE8n2AAAAAElFTkSuQmCC','base64');
const digest=createHash('sha256').update(png).digest('hex');
const modules=new Set(['main.mjs','panel.mjs','api.mjs','locale.mjs','a13.mjs','ga4.mjs','ga4-extended.mjs','gm-customer-draft.mjs','gm-final-status.mjs','gm-readiness.mjs','profile.mjs','strategy.mjs']);
let stage='start';const results=[];
const browser=await chromium.launch({executablePath:process.env.SMARTON_TEST_CHROMIUM||'/usr/bin/chromium',headless:true,args:['--no-sandbox']});
const assetURL=id=>'/owner/assets/'+generation+'/'+id;
const assets=[{id:'logo',mime:'image/png',label_tr:'Resmi logo',label_en:'Official logo',size:png.length,sha256:digest},{id:'promo_video',mime:'video/mp4',label_tr:'Orijinal tanıtım',label_en:'Original promo',size:32,sha256:'f'.repeat(64)}];
const respond=(route,data,gen=generation)=>route.fulfill({contentType:'application/json',headers:{'X-SMARTon-Owner-Generation':gen,'Cache-Control':'no-store'},body:JSON.stringify(data)});
try{
 for(const [name,viewport] of [['desktop',{width:1440,height:900}],['mobile',{width:390,height:844}]]){
  const page=await browser.newPage({viewport});let authorized=true,ownerShell=true,assetGen=generation,statusGen=generation,logout=false;const requests=[],bad=[],errors=[];
  page.on('pageerror',()=>errors.push('page_error'));
  await page.route('**/*',async route=>{
   const u=new URL(route.request().url());if(u.origin!==origin){bad.push('external');return route.abort();}
   requests.push(u.pathname);
   if(u.pathname==='/favicon.ico')return route.fulfill({status:204,body:''});
   if(u.pathname==='/customer/')return route.fulfill({contentType:'text/html; charset=utf-8',body:'<html><head><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/customer/panel.css"></head><body>'+(ownerShell?'<aside id="smarton-owner-assurance" data-generation="'+generation+'"></aside>':'')+'<div id="customer-root"></div><script type="module" src="/customer/main.mjs"></script></body></html>'});
   if(u.pathname==='/owner/status')return authorized?respond(route,{authenticated:true,assurance:'owner-password-only',customer_mfa:false,customer_data_ready:false,provider_ready:false,generation},statusGen):route.fulfill({status:401,body:''});
   if(u.pathname==='/owner/source-register')return authorized?respond(route,{version:1,generation,provider_data_live:false,rows:[],firebase_project_metadata:{state:"NOT_VERIFIED",analyticsVerified:false,readOnly:true}}):route.fulfill({status:401,body:''});
   if(u.pathname==='/owner/assets')return authorized?respond(route,{version:1,generation,assets},assetGen):route.fulfill({status:401,body:''});
   if(u.pathname===assetURL('logo'))return authorized?route.fulfill({contentType:'image/png',headers:{'Cache-Control':'no-store','Cross-Origin-Resource-Policy':'same-origin','X-SMARTon-Owner-Generation':generation},body:png}):route.fulfill({status:401,body:''});
   if(u.pathname===assetURL('promo_video')){bad.push('unrequested_video_bytes');return route.abort();}
   if(u.pathname==='/owner/logout'){logout=true;authorized=false;return route.fulfill({status:200,body:'logout form'})}
   if(u.pathname.startsWith('/customer/')){
    const n=u.pathname.slice('/customer/'.length);
    if(n==='panel.css')return route.fulfill({contentType:'text/css',body:await readFile(resolve(base,n))});
    if(!modules.has(n)){bad.push('unexpected_module');return route.abort();}
    try{return route.fulfill({contentType:'text/javascript; charset=utf-8',body:await readFile(resolve(['main.mjs','panel.mjs'].includes(n)?overlay:base,n))});}catch{bad.push(n);return route.abort();}
   }
   if(!ownerShell&&(u.pathname.startsWith('/v1/')||['/login/status','/health','/ready'].includes(u.pathname)))return route.fulfill({status:401,body:''});
   bad.push('unexpected_endpoint');return route.abort();
  });
  const mark=s=>{stage=name+':'+s};
  const image=page.locator('img[src="'+assetURL('logo')+'"]'),video=page.locator('video[src="'+assetURL('promo_video')+'"]');
  const absent=async()=>{assert.equal(await page.locator('img[src^="/owner/assets/"],video[src^="/owner/assets/"],a[href^="/owner/assets/"]').count(),0);};
  mark('load');await page.goto(origin+'/customer/');await page.getByRole('button',{name:'English',exact:true}).click();
  await page.getByText('Original brand and promotional assets',{exact:true}).waitFor();
  await image.waitFor();await image.scrollIntoViewIfNeeded();await page.waitForFunction(()=>document.querySelector('img[src^="/owner/assets/"]')?.naturalWidth>0);
  assert.equal(await image.getAttribute('alt'),'Official logo');assert.equal(await video.getAttribute('aria-label'),'Original promo');assert.equal(await video.getAttribute('preload'),'none');assert.equal(await video.evaluate(v=>v.controls),true);
  assert.equal(await page.locator('a[href="'+assetURL('logo')+'"]').getAttribute('rel'),'noopener noreferrer');
  assert.equal(await page.getByText('Owner access only. Original supplied files; not generated content or publishing.',{exact:true}).count(),1);
  assert.equal(await page.getByText('Firebase project API connection not verified.',{exact:true}).count(),1);results.push(name+'-en');
  mark('tr');await page.getByRole('button',{name:'Türkçe',exact:true}).click();await page.getByText('Orijinal marka ve tanıtım varlıkları',{exact:true}).waitFor();
  assert.equal(await image.getAttribute('alt'),'Resmi logo');assert.equal(await video.getAttribute('aria-label'),'Orijinal tanıtım');assert.equal(await page.getByText('Firebase proje API bağlantısı doğrulanmadı.',{exact:true}).count(),1);results.push(name+'-tr');
  mark('pagehide');await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));await absent();await page.evaluate(()=>window.dispatchEvent(new Event('pageshow')));await image.waitFor();results.push(name+'-lifecycle');
  mark('stale-asset');assetGen=staleGen;await page.getByRole('button',{name:'Yenile'}).click();await page.getByText('Özel dosya kaydı doğrulanamadı.',{exact:true}).waitFor();await absent();results.push(name+'-stale-asset');
  mark('stale-status');assetGen=generation;statusGen=staleGen;let before=requests.filter(x=>x==='/owner/assets').length;await page.getByRole('button',{name:'Yenile'}).click();await page.locator('dd[data-state="AUTH_REQUIRED"]').filter({hasText:/^Sahip oturumu doğrulanamadı$/}).waitFor();await absent();assert.equal(requests.filter(x=>x==='/owner/assets').length,before);results.push(name+'-stale-status');
  mark('unauth');statusGen=generation;authorized=false;before=requests.filter(x=>x==='/owner/assets').length;await page.getByRole('button',{name:'Yenile'}).click();await page.locator('dd[data-state="AUTH_REQUIRED"]').filter({hasText:/^Sahip oturumu doğrulanamadı$/}).waitFor();await absent();assert.equal(requests.filter(x=>x==='/owner/assets').length,before);results.push(name+'-unauth');
  mark('logout');authorized=true;await page.getByRole('button',{name:'Yenile'}).click();await image.waitFor();await page.getByRole('button',{name:'Sahip çıkışı'}).click();await page.waitForURL(origin+'/owner/logout');assert.equal(logout,true);await absent();assert.equal(requests.some(x=>x.startsWith('/v1/')),false);results.push(name+'-logout');
  mark('customer');ownerShell=false;before=requests.filter(x=>x.startsWith('/owner/')).length;await page.goto(origin+'/customer/');await page.waitForSelector('#customer-root button');await page.waitForTimeout(400);assert.equal(await page.locator('#owner-asset-title').count(),0);await absent();assert.equal(requests.filter(x=>x.startsWith('/owner/')).length,before);results.push(name+'-customer-isolation');
  assert.deepEqual(bad,[]);assert.deepEqual(errors,[]);await page.close();
 }
 console.log(JSON.stringify({actualChromium:true,passed:results.length,failed:0,cases:results,fixtureOnly:true,externalCalls:0,originalAssets:0}));
}catch(error){console.error('owner_asset_browser_failed stage='+stage);throw error;}finally{await browser.close()}
