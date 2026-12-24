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
// The real authenticated host installs a vetted, in-memory session provider.
// A missing provider or unavailable HTTPS service must not create demo data.
let provider=globalThis.smartonVerifiedSessionProvider||null;
let client=null;
try{
 if(ownerMode){provider=null;client=null;}
 else if(provider)client=createCustomerClient({origin:location.origin,getSessionToken:()=>provider?.getSessionToken?.()??null});
 else{provider=createCookieSession({origin:location.origin});client=createCustomerClient({origin:location.origin,cookieSession:provider});}
}catch{/* Unmounted/insecure host deliberately fails closed. */}
mountCustomerPanel(document.getElementById("customer-root"),{client,session:provider,ownerMode,readOwner});
