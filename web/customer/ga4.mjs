import {projectGA4Observation} from "./api.mjs";
export function ga4Projection(reply){
 return reply?.state==="AVAILABLE"&&Object.keys(reply).length===2?projectGA4Observation(reply.observation):null;
}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
export function renderGA4Observation(content,{t,locale,enabled,loading,observation,onRead}){
 const section=el("section","queue-block ga4-block");
 const header=el("div","queue-heading"),summary=el("div");
 summary.append(el("h2",null,t("ga4.title")),el("p","subline",t("ga4.scope")));
 const button=el("button","action",t("ga4.read"));button.type="button";button.addEventListener("click",onRead);
 header.append(summary,button);section.append(header);
 const status=el("p","queue-note");status.setAttribute("role","status");section.append(status);
 const grid=el("dl","queue-grid ga4-grid"),cells={};
 for(const [key,label] of [["sessions","ga4.sessions"],["day","ga4.day"],["asOf","ga4.asof"]]){
   const card=el("div","queue-cell");card.dataset.ga4Key=key;const value=el("dd");cells[key]=value;
   card.append(el("dt",null,t(label)),value);grid.append(card);
 }
 section.append(grid,el("p","queue-note",t("ga4.disclaimer")));content.append(section);
 function update({enabled,loading,observation}){
   const value=observation?projectGA4Observation(observation):null;
   button.disabled=!enabled||loading;grid.setAttribute("aria-busy",String(loading));
   status.textContent=t(loading?"state.loading":value?"ga4.observed":"ga4.unavailable");
   cells.sessions.textContent=value?new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB",{maximumFractionDigits:0}).format(value.sessions):t("data.no_value");
   cells.day.textContent=value?value.day:t("data.no_value");
   cells.asOf.textContent=value?new Date(value.asOf*1000).toISOString().replace("T"," ").replace(".000Z","Z"):t("data.no_value");
 }
 update({enabled,loading,observation});return {update};
}
