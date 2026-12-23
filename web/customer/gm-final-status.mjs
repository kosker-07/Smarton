import {projectGMFinalStatus} from "./api.mjs";
export function gmFinalStatusProjection(reply){
 return reply?.state==="AVAILABLE"&&Object.keys(reply).length===2?projectGMFinalStatus(reply.finalStatus):null;
}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
export function renderGMFinalStatus(content,{t,enabled,loading,finalStatus,onRead}){
 const section=el("section","queue-block gm-final-status"),header=el("div","queue-heading"),summary=el("div");
 summary.append(el("h2",null,t("gm.final.title")),el("p","subline",t("gm.final.scope")));
 const button=el("button","action",t("gm.final.read"));button.type="button";button.addEventListener("click",onRead);
 header.append(summary,button);section.append(header);
 const status=el("p","queue-note");status.dataset.gmFinalStatus="";status.setAttribute("role","status");status.setAttribute("aria-live","polite");
 section.append(status,el("p","queue-note",t("gm.final.no_execution")));content.append(section);
 function update({enabled,loading,finalStatus}){
  const value=finalStatus?projectGMFinalStatus(finalStatus):null;
  button.disabled=!enabled||loading;section.setAttribute("aria-busy",String(loading));
  status.textContent=t(loading?"state.loading":value?"gm.final."+value.state:"gm.final.unavailable");
 }
 update({enabled,loading,finalStatus});return {update};
}
