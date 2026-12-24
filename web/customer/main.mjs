import {createCustomerClient,createCookieSession} from "./api.mjs";
import {mountCustomerPanel} from "./panel.mjs";
// The real authenticated host installs a vetted, in-memory session provider.
// A missing provider or unavailable HTTPS service must not create demo data.
let provider=globalThis.smartonVerifiedSessionProvider||null;
let client=null;
try{
 if(provider)client=createCustomerClient({origin:location.origin,getSessionToken:()=>provider?.getSessionToken?.()??null});
 else{provider=createCookieSession({origin:location.origin});client=createCustomerClient({origin:location.origin,cookieSession:provider});}
}catch{/* Unmounted/insecure host deliberately fails closed. */}
mountCustomerPanel(document.getElementById("customer-root"),{client,session:provider});
