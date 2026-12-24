import {projectGMCustomerDraft} from "./api.mjs";
const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;};
export function renderGMCustomerDraft(content,{t,locale,enabled,loading,draft,onRead}){
 const section=el("section","queue-block gm-customer-draft"),head=el("div","queue-heading"),intro=el("div");
 const scope=el("p","subline",t("gm.draft.scope_pending"));intro.append(el("h2",null,t("gm.draft.title")),scope);
 const button=el("button","action",t("gm.draft.read"));button.type="button";button.addEventListener("click",onRead);head.append(intro,button);
 const area=el("div","gm-draft-body");area.dataset.gmCustomerDraft="";area.setAttribute("aria-live","polite");section.append(head,area,el("p","queue-note",t("gm.draft.no_execution")));content.append(section);
 function update({enabled,loading,draft}){
   button.disabled=!enabled||loading;section.setAttribute("aria-busy",String(loading));area.replaceChildren();
   const value=draft?projectGMCustomerDraft(draft):null;
   scope.textContent=t(value?"gm.draft.scope":"gm.draft.scope_pending");
   if(!value){area.append(el("p","queue-note",t(loading?"state.loading":"gm.draft.unavailable")));return;}
   const s=value.strategy,lang=locale==="tr"?"tr":"en";
   area.append(el("h3",null,t("gm.draft.objective")),el("p","subline",s.objective[lang]));
   area.append(el("h3",null,t("gm.draft.recommendations")));
   const list=el("ol","gm-draft-recommendations");
   for(const r of s.recommendations){
     const li=el("li",null);li.append(el("h4",null,r.title[lang]),el("p","subline",r.rationale[lang]));
     const fields=el("dl","queue-grid");
     for(const k of ["channel","proposed_work","metric","horizon","priority"]){
       const cell=el("div","queue-cell");cell.append(el("dt",null,t("gm.draft."+k)),el("dd",null,t("gm.draft.value."+r[k])));fields.append(cell);
     }
     li.append(fields);list.append(li);
   }
   area.append(list,el("h3",null,t("gm.draft.limitations")));
   const limits=el("ul",null);for(const item of s.limitations)limits.append(el("li",null,item[lang]));area.append(limits);
 }
 update({enabled,loading,draft});return {update};
}
