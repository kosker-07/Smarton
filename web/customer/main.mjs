import {createCustomerClient} from "./api.mjs";
import {mountCustomerPanel} from "./panel.mjs";
// The real authenticated host installs a vetted, in-memory session provider.
// A missing provider or unavailable HTTPS service must not create demo data.
const provider=globalThis.smartonVerifiedSessionProvider||null;
let client=null;
try{
 client=createCustomerClient({origin:location.origin,getSessionToken:()=>provider?.getSessionToken?.()??null});
}catch{/* Unmounted/insecure host deliberately fails closed. */}
mountCustomerPanel(document.getElementById("customer-root"),{client,session:provider});
