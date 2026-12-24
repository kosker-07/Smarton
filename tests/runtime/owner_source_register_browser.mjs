import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.SMARTON_TEST_PLAYWRIGHT||'playwright-core');
const base=resolve(process.env.SMARTON_OWNER_FIXTURE_WEB||'web/customer');
const overlay=resolve(process.env.SMARTON_OWNER_OVERLAY_WEB||'web/customer');
const generation='a'.repeat(64);const origin='https://owner-fixture.invalid';
// Drive all thirteen rows from the actual Python serializer, not a second JS schema.
const fixtureRows=JSON.parse(execFileSync(process.env.SMARTON_REGISTER_PYTHON||'python3',['-c',`import json,runpy
from internal.runtime.owner_source_register import parse_register,response_rows
fixture=runpy.run_path('tests/runtime/test_owner_source_register.py')
print(json.dumps(response_rows(parse_register(fixture['raw'](fixture['complete_register_fixture']())))))
`],{encoding:'utf8'}));
assert.equal(fixtureRows.length,13);
const registerSection='[aria-labelledby="owner-source-register-title"]';
const browser=await chromium.launch({executablePath:process.env.SMARTON_TEST_CHROMIUM||'/usr/bin/chromium',headless:true});
try{
 const page=await browser.newPage();page.on('pageerror',error=>console.error('browser fixture page error:',String(error.message).slice(0,240)));let stale=false,logout=false;const requests=[];
 await page.route('**/*',async route=>{
   const u=new URL(route.request().url());assert.equal(u.origin,origin);requests.push(u.pathname);
   if(u.pathname==='/customer/')return route.fulfill({contentType:'text/html; charset=utf-8',body:`<html><body><aside id="smarton-owner-assurance" data-generation="${generation}"></aside><div id="customer-root"></div><script type="module" src="/customer/main.mjs"></script></body></html>`});
   if(u.pathname==='/owner/source-register')return route.fulfill({contentType:'application/json',headers:{'X-SMARTon-Owner-Generation':stale?'b'.repeat(64):generation},body:JSON.stringify({version:1,generation,provider_data_live:false,firebase_project_metadata:{state:'NOT_VERIFIED',analyticsVerified:false,readOnly:true},rows:fixtureRows})});
   if(u.pathname==='/owner/assets')return route.fulfill({contentType:'application/json',headers:{'X-SMARTon-Owner-Generation':stale?'b'.repeat(64):generation,'Cache-Control':'no-store'},body:JSON.stringify({version:1,generation,assets:[]})});
   if(u.pathname==='/owner/status')return route.fulfill({contentType:'application/json',headers:{'X-SMARTon-Owner-Generation':stale?'b'.repeat(64):generation},body:JSON.stringify({authenticated:true,assurance:'owner-password-only',customer_mfa:false,customer_data_ready:false,provider_ready:false,generation})});
   if(u.pathname==='/owner/logout'){logout=true;return route.fulfill({status:200,body:'logout form'})}
   if(u.pathname.startsWith('/customer/')){
     const n=u.pathname.split('/').at(-1);if(!/^[a-z0-9-]+\.mjs$/.test(n))return route.abort();
     return route.fulfill({contentType:'text/javascript; charset=utf-8',body:await readFile(resolve(['main.mjs','panel.mjs'].includes(n)?overlay:base,n))});
   }
   if(u.pathname==='/favicon.ico')return route.abort();
   throw new Error(`Unexpected endpoint ${u.pathname}`);
 });
 await page.goto(origin+'/customer/');await page.getByRole('button',{name:'English',exact:true}).click();
 await page.getByText('Username and password · Not customer MFA',{exact:true}).waitFor();await page.getByText('Real GA4 API connectivity not verified.',{exact:true}).waitFor();
 assert.equal(await page.locator(registerSection).getByRole('heading',{level:3}).count(),13);
 for(const r of fixtureRows)await page.locator(registerSection).getByRole('heading',{name:r.label_en,exact:true}).waitFor();
 const adsCard=page.locator(registerSection).locator('section').filter({has:page.getByRole('heading',{name:'Google Ads',exact:true})});
 await adsCard.getByText('No accessible Google Ads account. Not connected.',{exact:true}).waitFor();
 assert.equal(await adsCard.getByText('Not verified',{exact:true}).count(),2);
 await page.getByText('Private files not yet loaded.',{exact:true}).waitFor();await page.getByText('Firebase project API connection not verified.',{exact:true}).waitFor();
 assert.equal(await page.locator('img[src^="/owner/assets/"],video[src^="/owner/assets/"],a[href^="/owner/assets/"]').count(),0);
 assert.equal(await page.getByRole('button',{name:'Owner sign out'}).isEnabled(),true);
 assert.equal(await page.getByText('Owner sign-in verified. Customer data, MFA and providers are disabled.').isVisible(),true);
 await page.getByRole('button',{name:'Türkçe',exact:true}).click();await page.getByText('Kullanıcı adı ve şifre · Müşteri MFA değil').waitFor();await page.getByText('Gerçek GA4 API bağlantısı doğrulanmadı.',{exact:true}).waitFor();
 assert.equal(await page.locator(registerSection).getByRole('heading',{level:3}).count(),13);
 for(const r of fixtureRows)await page.locator(registerSection).getByRole('heading',{name:r.label_tr,exact:true}).waitFor();
 await page.getByText('Erişilebilen bir Google Ads hesabı yok. Bağlı değil.',{exact:true}).waitFor();
 await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));assert.equal(await page.getByText('Gerçek GA4 API bağlantısı doğrulanmadı.',{exact:true}).count(),0);assert.equal(await page.locator(registerSection).getByRole('heading',{level:3}).count(),0);
 await page.evaluate(()=>window.dispatchEvent(new Event('pageshow')));await page.getByText('Gerçek GA4 API bağlantısı doğrulanmadı.',{exact:true}).waitFor();
 stale=true;await page.getByRole('button',{name:'Yenile'}).click();await page.getByText('Sahip oturumu doğrulanamadı').first().waitFor();assert.equal(await page.getByText('Gerçek GA4 API bağlantısı doğrulanmadı.',{exact:true}).count(),0);
 stale=false;await page.getByRole('button',{name:'Yenile'}).click();await page.getByText('Kullanıcı adı ve şifre · Müşteri MFA değil').waitFor();await page.getByText('Gerçek GA4 API bağlantısı doğrulanmadı.',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Sahip çıkışı'}).click();await page.waitForURL(origin+'/owner/logout');assert.equal(logout,true);
 assert.equal(requests.some(x=>x.startsWith('/owner/assets/')),false);assert.equal(requests.some(x=>x.startsWith('/v1/')),false);console.log('owner_frontend=PASS; all 13 serialized rows TR/EN; controlled intercepted endpoint, no provider, no actual DB');
}finally{await browser.close()}
