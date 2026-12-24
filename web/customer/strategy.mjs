// A write admission is distinct from draft generation; no provider action here.
const HOLD="smarton-strategy-admission-hold";
export function recoveryHold(storage){
 try{const value=storage.getItem(HOLD);return value===null?"IDLE":value==="1"?"UNKNOWN":"UNAVAILABLE";}catch{return "UNAVAILABLE";}
}
export function reserveAdmission(storage,random=globalThis.crypto){
 try{
   if(storage.getItem(HOLD)!==null||typeof random?.getRandomValues!=="function")return null;
   const raw=new Uint8Array(24);random.getRandomValues(raw);
   const key=Array.from(raw,x=>x.toString(16).padStart(2,"0")).join("");
   // Persist only an anonymous hold, never a key, identity, token or result.
   storage.setItem(HOLD,"1");
   if(storage.getItem(HOLD)!=="1")return null;
   return key;
 }catch{return null;}
}
export function clearAdmissionHold(storage){
 try{storage.removeItem(HOLD);return storage.getItem(HOLD)===null;}catch{return false;}
}
export function admissionOutcome(reply){
 if(!reply||typeof reply!=="object"||Object.keys(reply).length!==1)return "UNKNOWN";
 if(reply.state==="QUEUED")return "QUEUED";
 if(["DENIED","AUTH_REQUIRED","INVALID_REQUEST"].includes(reply.state))return "DENIED";
 if(reply.state==="EXISTING_REQUEST")return "DUPLICATE";
 if(reply.state==="LIMITED")return "LIMITED";
 return "UNKNOWN";
}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
export function renderStrategy(content,{t,state,enabled,onSubmit,narrow=false}){
 const section=el("section","queue-block strategy-block"),header=el("div","queue-heading"),summary=el("div");
 summary.append(el("h2",null,t("strategy.title")),el("p","subline",t("strategy.scope")));
 const button=el("button","action",t("strategy.request"));button.type="button";button.addEventListener("click",onSubmit);
 header.append(summary,button);section.append(header);
 const status=el("p","queue-note");status.setAttribute("role","status");status.setAttribute("aria-live","polite");
 section.append(status,el("p","queue-note",t(narrow?"strategy.narrow_rule":"strategy.no_retry")),el("p","queue-note",t("strategy.not_draft")));content.append(section);
 function update({state,enabled}){
   button.disabled=!enabled||state!=="IDLE";section.setAttribute("aria-busy",String(state==="PENDING"));
   status.textContent=t("strategy.state."+state);
 }
 update({state,enabled});return {update};
}
