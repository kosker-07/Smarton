import {projectA13Analysis} from "./api.mjs";
export function a13Projection(reply){
 return reply?.state==="AVAILABLE"&&Object.keys(reply).length===2?projectA13Analysis(reply.analysis):null;
}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
export function renderA13Analysis(content,{t,locale,enabled,loading,analysis,onRead}){
 const section=el("section","queue-block a13-block"),header=el("div","queue-heading"),summary=el("div");
 summary.append(el("h2",null,t("a13.title")),el("p","subline",t("a13.scope")));
 const button=el("button","action",t("a13.read"));button.type="button";button.addEventListener("click",onRead);
 header.append(summary,button);section.append(header);
 const status=el("p","queue-note");status.setAttribute("role","status");status.setAttribute("aria-live","polite");section.append(status);
 const details=el("dl","profile-records"),cells={};
 for(const name of ["review","confidence","evidence","actions"]){
   const row=el("div"),value=el("dd");value.dataset.a13Key=name;cells[name]=value;
   row.append(el("dt",null,t("a13."+name)),value);details.append(row);
 }
 section.append(details,el("p","queue-note",t("a13.disclaimer")));content.append(section);
 function update({enabled,loading,analysis}){
   const value=analysis?projectA13Analysis(analysis):null;
   button.disabled=!enabled||loading;details.setAttribute("aria-busy",String(loading));
   status.textContent=t(loading?"state.loading":value?"a13.available":"a13.unavailable");
   cells.review.textContent=value?t("a13.review."+value.reviewState):t("data.no_value");
   cells.confidence.textContent=value?new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB",{style:"percent",maximumFractionDigits:1}).format(value.modelConfidence):t("data.no_value");
   cells.evidence.textContent=value?String(value.evidenceCount):t("data.no_value");
   cells.actions.replaceChildren();
   if(!value)cells.actions.textContent=t("data.no_value");
   else if(!value.actionCodes.length)cells.actions.textContent=t("a13.actions_none");
   else {const list=el("ul","a13-actions");for(const code of value.actionCodes)list.append(el("li",null,t("a13.action."+code)));cells.actions.append(list);}
 }
 update({enabled,loading,analysis});return {update};
}
