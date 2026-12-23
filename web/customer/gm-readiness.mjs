import {projectGMReadiness,GM_EVIDENCE_KEYS} from "./api.mjs";
export function gmReadinessProjection(reply){
 return reply?.state==="AVAILABLE"&&Object.keys(reply).length===2?projectGMReadiness(reply.readiness):null;
}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
export function renderGMReadiness(content,{t,enabled,loading,readiness,onRead}){
 const section=el("section","queue-block gm-readiness"),header=el("div","queue-heading"),summary=el("div");
 summary.append(el("h2",null,t("gm.title")),el("p","subline",t("gm.scope")));
 const button=el("button","action",t("gm.read"));button.type="button";button.addEventListener("click",onRead);
 header.append(summary,button);section.append(header);
 const status=el("p","queue-note");status.setAttribute("role","status");status.setAttribute("aria-live","polite");section.append(status);
 const list=el("dl","profile-records gm-checklist"),cells={};
 for(const name of GM_EVIDENCE_KEYS){
   const row=el("div"),value=el("dd");value.dataset.gmKey=name;cells[name]=value;
   row.append(el("dt",null,t("gm.input."+name)),value);list.append(row);
 }
 section.append(list,el("p","queue-note",t("gm.not_authorized")),el("p","queue-note",t("gm.queue_distinction")));content.append(section);
 function update({enabled,loading,readiness}){
   const value=readiness?projectGMReadiness(readiness):null;
   button.disabled=!enabled||loading;list.setAttribute("aria-busy",String(loading));
   status.textContent=t(loading?"state.loading":value?value.allEvidenceReady?"gm.complete":"gm.partial":"gm.unavailable");
   for(const name of GM_EVIDENCE_KEYS)cells[name].textContent=value?t("gm.state."+value.inputs[name]):t("data.no_value");
 }
 update({enabled,loading,readiness});return {update};
}
