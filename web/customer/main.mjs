import {createCustomerClient,createCookieSession} from "./api.mjs";
import {mountCustomerPanel} from "./panel.mjs";
const ownerMarker=document.getElementById("smarton-owner-assurance");
const ownerGeneration=ownerMarker?.dataset?.generation;
const ownerMode=!!ownerMarker; // a server-rendered marker, never customer identity
async function readOwner(){
 if(!/^[a-f0-9]{64}$/.test(ownerGeneration||""))return false;
 try{
   const reply=await fetch("/owner/status",{method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error"});
   if(!reply.ok||reply.headers.get("x-smarton-owner-generation")!==ownerGeneration)return false;
   const value=await reply.json();return !!value&&Object.keys(value).sort().join(",")==="assurance,authenticated,customer_data_ready,customer_mfa,generation,provider_ready"&&value.authenticated===true&&value.assurance==="owner-password-only"&&value.customer_data_ready===false&&value.customer_mfa===false&&value.provider_ready===false&&value.generation===ownerGeneration;
 }catch{return false}
}
async function readOwnerRegister(){
 if(!/^[a-f0-9]{64}$/.test(ownerGeneration||""))return null;
 try{
   const reply=await fetch("/owner/source-register",{method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error"});
   if(!reply.ok||reply.headers.get("x-smarton-owner-generation")!==ownerGeneration)return null;
   const v=await reply.json();
   if(!v||Object.keys(v).sort().join(",")!=="generation,provider_data_live,rows,version"||v.version!==1||v.generation!==ownerGeneration||v.provider_data_live!==false||!Array.isArray(v.rows)||v.rows.length>12)return null;
   const text=x=>typeof x==="string"&&x.length>0&&x.length<=512;
   const seen=new Set();for(const r of v.rows){
     if(!r||Object.keys(r).sort().join(",")!=="api,as_of,evidence,facts,information,interactive,label_en,label_tr,links,markets,plans,source"||!text(r.source)||seen.has(r.source)||!text(r.label_tr)||!text(r.label_en)||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(r.as_of)||!["received","requested","pending","not_received","not_applicable"].includes(r.information)||!["verified","pending","invite_expired","sign_in_rejected","not_verified","not_applicable"].includes(r.interactive)||!["requested","pending_smoke","not_verified","not_applicable"].includes(r.api)||!["source_verified","reported","not_verified"].includes(r.evidence)||!Array.isArray(r.facts)||r.facts.length>20)return null;
     const exactCodes=(a,allowed)=>Array.isArray(a)&&a.length<=allowed.length&&new Set(a).size===a.length&&a.every(x=>allowed.includes(x));
     if(!Array.isArray(r.plans)||![0,3].includes(r.plans.length)||r.plans.length&&(r.source!=="pricing"||r.evidence!=="source_verified"||r.information!=="received")||r.plans.some(x=>!x||Object.keys(x).sort().join(",")!=="amount_cents,currency,months"||x.currency!=="USD"||![1,6,12].includes(x.months)||!Number.isSafeInteger(x.amount_cents)||x.amount_cents<1||x.amount_cents>1000000)||new Set(r.plans.map(x=>x.months)).size!==r.plans.length)return null;
     if(!exactCodes(r.markets,["UA","KZ","TR","AE","US","GB","CA"])||r.markets.length&&(r.source!=="marketing_brief"||r.evidence!=="source_verified"||r.information!=="received"))return null;
     const linkUrls={website:"https://smarton.biz/en/",app_store_redirect:"https://onelink.to/8x8rp3"};
     if(!Array.isArray(r.links)||r.links.length>2||r.links.length&&(r.source!=="marketing_brief"||r.evidence!=="source_verified"||r.information!=="received")||r.links.some(x=>!x||Object.keys(x).sort().join(",")!=="code,en,tr,url"||!Object.hasOwn(linkUrls,x.code)||x.url!==linkUrls[x.code]||!text(x.en)||!text(x.tr))||new Set(r.links.map(x=>x.code)).size!==r.links.length)return null;
     seen.add(r.source);const codes=new Set();for(const f of r.facts){if(!f||Object.keys(f).sort().join(",")!=="code,en,tr"||!text(f.code)||codes.has(f.code)||!text(f.en)||!text(f.tr))return null;codes.add(f.code);}
   }
   return v.rows;
 }catch{return null}
}
// The real authenticated host installs a vetted, in-memory session provider.
// A missing provider or unavailable HTTPS service must not create demo data.
let provider=globalThis.smartonVerifiedSessionProvider||null;
let client=null;
try{
 if(ownerMode){provider=null;client=null;}
 else if(provider)client=createCustomerClient({origin:location.origin,getSessionToken:()=>provider?.getSessionToken?.()??null});
 else{provider=createCookieSession({origin:location.origin});client=createCustomerClient({origin:location.origin,cookieSession:provider});}
}catch{/* Unmounted/insecure host deliberately fails closed. */}
mountCustomerPanel(document.getElementById("customer-root"),{client,session:provider,ownerMode,readOwner,readOwnerRegister});
