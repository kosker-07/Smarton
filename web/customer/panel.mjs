import {SOURCE_STATUS_KEYS,projectSourceStatus,projectGMCustomerDraft} from "./api.mjs";
import {renderStrategy,recoveryHold,reserveAdmission,clearAdmissionHold,admissionOutcome,requestIsOpen,shownAdmission} from "./strategy.mjs";
import {renderGMFinalStatus,gmFinalStatusProjection} from "./gm-final-status.mjs";
import {renderGMCustomerDraft} from "./gm-customer-draft.mjs";
import {renderGMReadiness,gmReadinessProjection} from "./gm-readiness.mjs";
import {renderA13Analysis,a13Projection} from "./a13.mjs";
import {renderGA4Observation,ga4Projection} from "./ga4.mjs";
import {renderGA4Extended,extendedProjection} from "./ga4-extended.mjs";
import {renderProfiles,profileProjection,validProfileBinding} from "./profile.mjs";
import {QUEUE_KEYS,validQueueCounts,BUDGET_KINDS,BUDGET_CURRENCIES,validBudgetScope,projectBudgetReport,validProviderKeyStatus,parseUsdCap} from "./api.mjs";
import {chooseLocale,text,apiLabel,jobLabel,budgetMinor} from "./locale.mjs";

const VIEWS=["overview","strategy","agents","competitors","creative","connections","profiles","budget","reports","audit"];
const ICONS={
 overview:"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
 strategy:"M4 18l5-5 4 4 7-11M14 6h6v6",
 agents:"M4 20v-3a4 4 0 0 1 4-4h8a4 4 0 0 1 4 4v3M12 10a4 4 0 1 0 0-8 4 4 0 0 0 0 8",
 competitors:"M3 20h18M5 17V9M10 17V4M15 17v-6M20 17V7",
 creative:"M4 5h16v14H4zM7 15l4-4 3 3 2-2 4 4",
 connections:"M9 15l6-6M8 17l-2 2a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0M16 7l2-2a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0",
 profiles:"M4 4h16v16H4zM8 8h8M8 12h8M8 16h5",
 budget:"M3 6h18v12H3zM7 12h2m6 0h2M12 9v6",
 reports:"M5 3h10l4 4v14H5zM14 3v5h5M8 12h8M8 16h8",
 audit:"M12 3l8 3v6a9 9 0 0 1-8 9 9 9 0 0 1-8-9V6zM8 12l3 3 5-6"
};
const validString=(s,max=160)=>typeof s==="string"&&s.trim()&&s.length<=max;
const safeObject=x=>x&&typeof x==="object"&&!Array.isArray(x);
function el(tag,className,textValue){
 const node=document.createElement(tag);
 if(className)node.className=className;
 if(textValue!==undefined)node.textContent=textValue;
 return node;
}
function icon(view){
 const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
 svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("aria-hidden","true");svg.setAttribute("focusable","false");
 const path=document.createElementNS("http://www.w3.org/2000/svg","path");path.setAttribute("d",ICONS[view]);path.setAttribute("stroke-linecap","round");path.setAttribute("stroke-linejoin","round");svg.append(path);return svg;
}
async function boundedResult(fn,ms=8000){
 let timer;
 try{return await Promise.race([Promise.resolve().then(fn).then(value=>({ok:true,value})),new Promise(resolve=>{timer=setTimeout(()=>resolve({ok:false}),ms)})]);}
 catch{return {ok:false};}finally{clearTimeout(timer);}
}
async function bounded(fn){const result=await boundedResult(fn);return result.ok?result.value:null;}
const unknown=()=>({state:"UNAVAILABLE"});
export function mountCustomerPanel(root,{readOnly=false,mayAsk=false,mayReadBudget=false,client=null,session=null,ownerMode=false,readOwner=null,readOwnerRegister=null,readOwnerAssets=null}={}){
 if(ownerMode===true){client=null;session=null;}else{ownerMode=false;readOwner=null;readOwnerRegister=null;readOwnerAssets=null;}
 let ownerConnected=false,ownerChecked=false,ownerRegister=null,ownerAssets=null,ownerFirebase=null,ownerTimer=null;
 const ownerVisible=()=>document.visibilityState!=="hidden";
 function invalidateOwner(){if(!ownerMode||disposed)return;generation++;ownerConnected=false;ownerChecked=false;ownerRegister=null;ownerAssets=null;ownerFirebase=null;loading=false;render();}
 function ownerVisibility(){if(!ownerVisible())invalidateOwner();else void refresh();}
 function ownerPageShow(){if(ownerVisible())void refresh();}
 function ownerPageHide(){invalidateOwner();}
 if(!(root instanceof HTMLElement))throw new TypeError("panel root required");
 if(typeof session?.getAccount!=="function"||(session?.mode!=="cookie"&&typeof session?.getSessionToken!=="function")||typeof session?.subscribe!=="function")session=null;
 let saved;
 try{saved=localStorage.getItem("smarton-customer-locale")}catch{}
 let locale=chooseLocale(saved||navigator.language);
 let view="overview",generation=0,account=null,snapshot=null,queue=unknown(),health=unknown(),ready=unknown(),loading=false;
 let budget=unknown(),budgetLoading=false,budgetRevision=0,budgetRender=null,activeBinding=null;
 let strategyStorage=null;try{strategyStorage=sessionStorage}catch{}
 let strategyState=recoveryHold(strategyStorage),strategyBinding=null,strategyRevision=0,strategyRender=null;
 let asked=null,askedLoading=false,askedTried=false,askedRevision=0;
 let gm=null,gmLoading=false,gmRevision=0,gmRender=null;
 let sourceStatus=null,sourceLoading=false,sourceRevision=0,sourceRender=null;
 let finalGM=null,finalGMLoading=false,finalGMRevision=0,finalGMRender=null;
 let gmDraft=null,gmDraftLoading=false,gmDraftRevision=0,gmDraftRender=null;
 let a13=null,a13Loading=false,a13Revision=0,a13Render=null;
 let ga4=null,ga4Loading=false,ga4Revision=0,ga4Render=null;
 let extKind="overview",ext=null,extLoading=false,extRevision=0,extRender=null;
 let profileKind="product",profileVersion="",profile=null,profileLoading=false,profileRevision=0,profileRender=null;
 let budgetSelection={kind:"",periodStart:"",currency:""};
 let vault=unknown(),vaultBusy=false,vaultRevision=0,vaultFeedback=null,vaultPassword=null,vaultConfirm=false;
 let disposed=false,unsubscribe=null,authBusy=false,logoutPending=false,logoutConfirmed=false;
 const t=k=>text(locale,k), label=s=>apiLabel(locale,s);
 root.replaceChildren();
 const shell=el("div","shell"), skip=el("a","skip");skip.href="#customer-main";
 const header=el("header","glass top"), brand=el("div","brandline"), logo=el("strong","wordmark","SMART");logo.append(el("span",null,"on"));const subtitle=el("small");brand.append(logo,subtitle);
 const controls=el("div","controls"),lang=el("div","lang"),langButtons={};
 lang.setAttribute("role","group");
 for(const code of ["tr","en"]){const b=el("button",null,code.toUpperCase());b.type="button";b.addEventListener("click",()=>setLocale(code));langButtons[code]=b;lang.append(b)}
 const refreshButton=el("button","action");refreshButton.type="button";refreshButton.addEventListener("click",refresh);
 const authButton=el("button","action primary");authButton.type="button";authButton.addEventListener("click",async()=>{
   if(ownerMode){if(!loading&&!authBusy)location.assign(ownerConnected?"/owner/logout":"/owner/login");return;}
   const method=account||logoutPending?"signOut":"signIn";
   if(loading||authBusy||(logoutPending&&session?.mode!=="cookie")||typeof session?.[method]!=="function"||(method==="signIn"&&session?.mode==="cookie"&&session.canSignIn!==true))return;
   authBusy=true;generation++;loading=false;
   if(method==="signOut"){logoutPending=true;logoutConfirmed=false;account=null;snapshot=null;queue=unknown();clearBudget(true);clearVault();clearProfile(true);clearGA4();clearA13();clearGM();clearSources();clearStrategy(false);activeBinding=null;}
   render();
   // Login/logout is initiated only by the customer. A trusted provider must
   // confirm signout (or signal signedOut) before we read account state again.
   const acknowledged=await bounded(()=>session[method]());
   if(disposed)return;
   if(method==="signOut"&&acknowledged===true)logoutConfirmed=true;
   authBusy=false;render();
   if(logoutPending)await verifyLogout();else await refresh();
 });
 controls.append(lang,refreshButton,authButton);header.append(brand,controls);
 const layout=el("div","layout"),sidebar=el("nav","glass sidebar"),nav=el("div","nav-list"),navButtons={};
 for(const name of VIEWS){const b=el("button","nav-button");b.type="button";const title=el("span");b.append(icon(name),title);b.addEventListener("click",()=>{
   if(view==="connections"&&name!==view)clearSources();
   if(view==="profiles"&&name!==view)clearProfile();
   if(view==="reports"&&name!==view)clearGA4();
   if(view==="strategy"&&name!==view){clearA13();clearGM();clearAsked();}
   view=name;renderContent();
   // At the single-column breakpoint navigation sits above the content.
   // Explicit activation moves focus to the selected section and its top;
   // background refreshes and language changes never trigger this.
   if(window.matchMedia("(width < 58rem)").matches){
     const heading=content.querySelector("#view-title");
     heading?.focus({preventScroll:true});
     heading?.scrollIntoView({block:"start",inline:"nearest",behavior:"instant"});
   }
 });navButtons[name]={b,title};nav.append(b)}
 sidebar.append(nav);
 const main=el("main");main.id="customer-main";main.tabIndex=-1;
 const strip=el("dl","glass status-strip"),status={};
 for(const name of ["service","readiness","connected_account",...(ownerMode?["owner_assurance"]:[])]){const wrap=el("div"),dt=el("dt"),dd=el("dd"),dot=el("span","state-dot"),value=el("span");dot.setAttribute("aria-hidden","true");dd.append(dot,value);wrap.append(dt,dd);strip.append(wrap);status[name]={dt,dd,value}}
 strip.setAttribute("aria-live","polite");
 const content=el("section","glass content");content.setAttribute("aria-labelledby","view-title");
 const footer=el("footer");main.append(strip,content,footer);layout.append(sidebar,main);shell.append(skip,header,layout);root.append(shell);
 function setLocale(code){
   locale=chooseLocale(code);try{localStorage.setItem("smarton-customer-locale",locale)}catch{}
   render();
 }
 function stateRow(name,state,value){const row=status[name];row.dt.textContent=t("panel."+name);row.dd.dataset.state=state;row.value.textContent=value}
 function recordList(rows){const dl=el("dl");for(const [k,v] of rows){const div=el("div");div.append(el("dt",null,t(k)),el("dd",null,v));dl.append(div)}return dl}
 function clearBudget(clearSelection=false){
   budgetRevision++;budget=unknown();budgetLoading=false;
   if(clearSelection)budgetSelection={kind:"",periodStart:"",currency:""};
 }
 async function readBudget(){
   if(disposed||loading||authBusy||logoutPending||!account||!activeBinding||budgetLoading||
      typeof client?.budgetReport!=="function"||!validBudgetScope(budgetSelection))return;
   const scope=Object.freeze({...budgetSelection}),binding=activeBinding,ticket=generation,revision=++budgetRevision;
   budget=unknown();budgetLoading=true;budgetRender?.();
   const before=await bounded(()=>session?.mode==="cookie"?session.getViewTag?.():session?.getSessionToken());
   let reply=null;
   if(before===binding&&ticket===generation&&revision===budgetRevision&&!logoutPending)
      reply=await bounded(()=>client.budgetReport(scope,binding));
   const after=await bounded(()=>session?.mode==="cookie"?session.getViewTag?.():session?.getSessionToken());
   if(disposed||ticket!==generation||revision!==budgetRevision||logoutPending)return;
   const projected=after===binding&&activeBinding===binding&&reply?.state==="AVAILABLE"?projectBudgetReport(scope,reply.report):null;
   budget=projected?{state:"AVAILABLE",report:projected}:unknown();budgetLoading=false;budgetRender?.();
 }
 function strategyEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.[readOnly?"askForStrategyDraft":"requestStrategyDraft"]==="function"&&(!readOnly||mayAsk);}
 // The narrow address first reads what became of the last request; until then nothing can be asked.
 function strategyView(){
   const state=!account?"UNAVAILABLE":readOnly?shownAdmission(strategyState,asked,askedLoading):strategyState;
   return {state,enabled:strategyEnabled(),request:asked,reading:askedLoading,readable:askedReadable()};
 }
 function showStrategy(){strategyRender?.update(strategyView());}
 function askedReadable(){return readOnly&&mayAsk&&strategyEnabled()&&strategyState!=="PENDING"&&typeof client?.strategyRequestState==="function";}
 function clearAsked(){askedRevision++;asked=null;askedLoading=false;askedTried=false;showStrategy();}
 async function readAsked(){
   if(disposed||view!=="strategy"||askedLoading||!askedReadable())return;
   const binding=activeBinding,ticket=generation,revision=++askedRevision;
   const current=()=>!disposed&&view==="strategy"&&ticket===generation&&revision===askedRevision&&activeBinding===binding&&strategyEnabled();
   asked=null;askedLoading=true;askedTried=true;showStrategy();
   const before=await bounded(()=>session.verifyViewTag(binding));let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.strategyRequestState(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   askedLoading=false;asked=before===true&&after===true&&reply?.state==="AVAILABLE"?reply.request:null;
   // The server has settled the last request, so a doubt kept in this tab is over. Asking again stays the customer's own click.
   if(asked!==null&&!requestIsOpen(asked)&&strategyState!=="PENDING")strategyState=clearAdmissionHold(strategyStorage)?"IDLE":"UNAVAILABLE";
   showStrategy();
 }
 function clearStrategy(confirmed){
   strategyRevision++;strategyBinding=null;
   strategyState=confirmed&&clearAdmissionHold(strategyStorage)?"IDLE":recoveryHold(strategyStorage);
   clearAsked();
 }
 function suspendStrategy(){clearAsked();strategyRevision++;if(strategyState==="PENDING")strategyState="UNKNOWN";}
 function bindStrategy(binding){
   if(!validProfileBinding(binding))return;
   if(strategyBinding&&strategyBinding!==binding)clearStrategy(true);
   strategyBinding=binding;
 }
 async function submitStrategy(){
   if(disposed||view!=="strategy"||!strategyEnabled()||strategyView().state!=="IDLE")return;
   const binding=activeBinding,ticket=generation,revision=++strategyRevision;
   const current=()=>!disposed&&ticket===generation&&revision===strategyRevision&&activeBinding===binding&&strategyEnabled();
   // Lock immediately before asynchronous verification, preventing double clicks.
   strategyState="PENDING";showStrategy();
   const before=await bounded(()=>session.verifyViewTag(binding));
   if(!current())return;
   if(before!==true){strategyState="DENIED";showStrategy();return;}
   const key=reserveAdmission(strategyStorage);
   if(key===null){strategyState="UNAVAILABLE";showStrategy();return;}
   const reply=await bounded(()=>readOnly?client.askForStrategyDraft(key,binding):client.requestStrategyDraft(key,binding));
   const after=await bounded(()=>session.verifyViewTag(binding));
   if(!current())return;
   strategyState=after===true?admissionOutcome(reply):"UNKNOWN";
   if(readOnly)asked=strategyState==="QUEUED"?"QUEUED":null;
   showStrategy();
 }
 function sourceEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.sourceStatus==="function";}
 function clearSources(){sourceRevision++;sourceStatus=null;sourceLoading=false;sourceRender?.();}
 async function readSources(){
   if(disposed||!sourceEnabled()||sourceLoading||view!=="connections")return;
   const binding=activeBinding,ticket=generation,revision=++sourceRevision;
   const current=()=>!disposed&&view==="connections"&&ticket===generation&&revision===sourceRevision&&activeBinding===binding&&sourceEnabled();
   sourceStatus=null;sourceLoading=true;sourceRender?.();
   const before=await bounded(()=>session.verifyViewTag(binding));let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.sourceStatus(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   sourceStatus=before===true&&after===true&&reply?.state==="AVAILABLE"?projectSourceStatus(reply.sourceStatus):null;
   sourceLoading=false;sourceRender?.();
 }
 function renderSources(){
   const section=el("section","queue-block"),head=el("div","queue-heading"),summary=el("div");
   summary.append(el("h2",null,t("source.title")),el("p","subline",t("source.scope")));
   const button=el("button","action",t("source.refresh"));button.type="button";button.addEventListener("click",()=>void readSources());head.append(summary,button);section.append(head);
   const grid=el("dl","queue-grid"),cells={};
   for(const key of SOURCE_STATUS_KEYS){
     const card=el("div","queue-cell");card.dataset.sourceKey=key;
     const title=el("dt",null,t("source."+key)),value=el("dd"),date=el("p","queue-note");
     value.setAttribute("role","status");card.append(title,value,date);grid.append(card);cells[key]={value,date};
   }
   section.append(grid,el("p","queue-note",t("source.shared")),el("p","queue-note",t("source.no_authority")));content.append(section);
   sourceRender=()=>{
     button.disabled=!sourceEnabled()||sourceLoading;section.setAttribute("aria-busy",String(sourceLoading));
     for(const key of SOURCE_STATUS_KEYS){
       const row=sourceStatus?.sources?.[key],cell=cells[key];
       cell.value.textContent=t(sourceLoading?"state.loading":row?.state==="OBSERVED"?"source.observed":"source.unverified");
       cell.date.textContent=row?.state==="OBSERVED"?t("source.observed_at")+" "+new Date(row.asOf*1000).toISOString().replace("T"," ").replace(".000Z","Z"):"";
     }
   };sourceRender();
 }
 function gmDraftEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.gmCustomerDraft==="function";}
 function clearGMDraft(){gmDraftRevision++;gmDraft=null;gmDraftLoading=false;gmDraftRender?.update({enabled:gmDraftEnabled(),loading:false,draft:null});}
 async function readGMDraft(){
   if(disposed||!gmDraftEnabled()||gmDraftLoading||view!=="strategy")return;
   const binding=activeBinding,ticket=generation,revision=++gmDraftRevision;
   const current=()=>!disposed&&view==="strategy"&&ticket===generation&&revision===gmDraftRevision&&activeBinding===binding&&gmDraftEnabled();
   gmDraft=null;gmDraftLoading=true;gmDraftRender?.update({enabled:true,loading:true,draft:null});
   const before=await bounded(()=>session.verifyViewTag(binding));let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.gmCustomerDraft(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   gmDraft=before===true&&after===true&&reply?.state==="AVAILABLE"?projectGMCustomerDraft(reply.draft):null;
   gmDraftLoading=false;gmDraftRender?.update({enabled:gmDraftEnabled(),loading:false,draft:gmDraft});
 }
 function finalGMEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.gmFinalStatus==="function";}
 function clearFinalGM(){finalGMRevision++;finalGM=null;finalGMLoading=false;finalGMRender?.update({loading:false,finalStatus:null,enabled:finalGMEnabled()});}
 async function readFinalGM(){
   if(disposed||!finalGMEnabled()||finalGMLoading||view!=="strategy")return;
   const binding=activeBinding,ticket=generation,revision=++finalGMRevision;
   const current=()=>!disposed&&view==="strategy"&&ticket===generation&&revision===finalGMRevision&&activeBinding===binding&&finalGMEnabled();
   finalGM=null;finalGMLoading=true;finalGMRender?.update({loading:true,finalStatus:null,enabled:true});
   const before=await bounded(()=>session.verifyViewTag(binding));
   let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.gmFinalStatus(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   finalGM=before===true&&after===true?gmFinalStatusProjection(reply):null;
   // A fresh status is not a binding to any previously displayed or pending draft.
   // Invalidate both; only a new reader response may independently permit display.
   const draftWasRequested=gmDraft!==null||gmDraftLoading;
   clearGMDraft();
   if(draftWasRequested&&finalGM)void readGMDraft();
   finalGMLoading=false;finalGMRender?.update({loading:false,finalStatus:finalGM,enabled:finalGMEnabled()});
 }
 function gmEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.gmReadiness==="function";}
 function clearGM(){clearGMDraft();clearFinalGM();gmRevision++;gm=null;gmLoading=false;gmRender?.update({loading:false,readiness:null,enabled:gmEnabled()});}
 async function readGM(){
   if(disposed||!gmEnabled()||gmLoading||view!=="strategy")return;
   const binding=activeBinding,ticket=generation,revision=++gmRevision;
   const current=()=>!disposed&&view==="strategy"&&ticket===generation&&revision===gmRevision&&activeBinding===binding&&gmEnabled();
   gm=null;gmLoading=true;gmRender?.update({loading:true,readiness:null,enabled:true});
   const before=await bounded(()=>session.verifyViewTag(binding));
   let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.gmReadiness(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   gm=before===true&&after===true?gmReadinessProjection(reply):null;
   gmLoading=false;gmRender?.update({loading:false,readiness:gm,enabled:gmEnabled()});
 }
 function a13Enabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.a13Latest==="function";}
 function clearA13(){a13Revision++;a13=null;a13Loading=false;a13Render?.update({loading:false,analysis:null,enabled:a13Enabled()});}
 async function readA13(){
   if(disposed||!a13Enabled()||a13Loading||view!=="strategy")return;
   const binding=activeBinding,ticket=generation,revision=++a13Revision;
   const current=()=>!disposed&&view==="strategy"&&ticket===generation&&revision===a13Revision&&activeBinding===binding&&a13Enabled();
   a13=null;a13Loading=true;a13Render?.update({loading:true,analysis:null,enabled:true});
   const before=await bounded(()=>session.verifyViewTag(binding));
   let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.a13Latest(binding));
   const after=current()?await bounded(()=>session.verifyViewTag(binding)):false;
   if(!current())return;
   a13=before===true&&after===true?a13Projection(reply):null;
   a13Loading=false;a13Render?.update({loading:false,analysis:a13,enabled:a13Enabled()});
 }
 function ga4Enabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.ga4Latest==="function";}
 function clearGA4(){clearExt(true);ga4Revision++;ga4=null;ga4Loading=false;ga4Render?.update({loading:false,observation:null,enabled:ga4Enabled()});}
 async function readGA4(){
   if(disposed||!ga4Enabled()||ga4Loading||view!=="reports")return;
   const binding=activeBinding,ticket=generation,revision=++ga4Revision;
   const current=()=>!disposed&&view==="reports"&&ticket===generation&&revision===ga4Revision&&activeBinding===binding&&ga4Enabled();
   ga4=null;ga4Loading=true;ga4Render?.update({loading:true,observation:null,enabled:true});
   const before=await bounded(()=>session.verifyViewTag(binding));
   let reply=null;
   if(current()&&before===true)reply=await bounded(()=>client.ga4Latest(binding));
   const after=await bounded(()=>session.verifyViewTag(binding));
   if(!current())return;
   ga4=before===true&&after===true?ga4Projection(reply):null;
   ga4Loading=false;ga4Render?.update({loading:false,observation:ga4,enabled:ga4Enabled()});
 }
 function extEnabled(){return ga4Enabled()&&typeof client?.ga4Report==="function";}
 function clearExt(reset=false){extRevision++;ext=null;extLoading=false;if(reset)extKind="overview";extRender?.update({enabled:extEnabled(),loading:false,kind:extKind,report:null});}
 function selectExt(kind){if(!["overview","channels","daily"].includes(kind)||kind===extKind)return;extKind=kind;clearExt();}
 async function readExt(){
  if(disposed||!extEnabled()||extLoading||view!=="reports")return;
  const binding=activeBinding,ticket=generation,revision=++extRevision,kind=extKind;
  const current=()=>!disposed&&view==="reports"&&ticket===generation&&revision===extRevision&&activeBinding===binding&&extKind===kind&&extEnabled();
  ext=null;extLoading=true;extRender?.update({enabled:true,loading:true,kind,report:null});
  const before=await bounded(()=>session.verifyViewTag(binding));let reply=null;
  if(current()&&before===true)reply=await bounded(()=>client.ga4Report(kind,binding));
  const after=await bounded(()=>session.verifyViewTag(binding));if(!current())return;
  ext=before===true&&after===true?extendedProjection(kind,reply):null;extLoading=false;extRender?.update({enabled:extEnabled(),loading:false,kind,report:ext});
 }
 function profileEnabled(){return !!account&&!loading&&!authBusy&&!logoutPending&&session?.mode==="cookie"&&validProfileBinding(activeBinding)&&typeof session.verifyViewTag==="function"&&typeof client?.profileLatest==="function"&&typeof client?.profileVersion==="function";}
 function clearProfile(reset=false){profileRevision++;profile=null;profileLoading=false;if(reset){profileKind="product";profileVersion="";}profileRender?.update({loading:false,profile:null,enabled:profileEnabled()});}
 function setProfileScope(kind,version){profileKind=kind;profileVersion=version;clearProfile();}
 async function readProfile(kind,rawVersion){
   setProfileScope(kind,rawVersion);
   if(!profileEnabled()||disposed)return;
   const version=rawVersion===""?null:/^[1-9][0-9]{0,15}$/.test(rawVersion)?Number(rawVersion):NaN;
   if(version!==null&&(!Number.isSafeInteger(version)||version<1))return;
   const binding=activeBinding,ticket=generation,revision=++profileRevision;
   const current=()=>!disposed&&view==="profiles"&&ticket===generation&&revision===profileRevision&&activeBinding===binding&&profileEnabled();
   profileLoading=true;profileRender?.update({loading:true,profile:null,enabled:true});
   const before=await bounded(()=>session.verifyViewTag(binding));
   let reply=null;
   if(current()&&before===true)reply=await bounded(()=>version===null?client.profileLatest(kind,binding):client.profileVersion(kind,version,binding));
   const after=await bounded(()=>session.verifyViewTag(binding));
   if(!current())return;
   profile=before===true&&after===true?profileProjection(kind,reply,version):null;
   profileLoading=false;profileRender?.update({loading:false,profile,enabled:profileEnabled()});
 }
 // Closed at this address: said once, in words, with no control that could not work.
 function renderClosed(titleKey,noteKey){
   const section=el("section","queue-block closed-block"),badge=el("span","queue-badge",t("closed.badge")),head=el("div","queue-heading");badge.dataset.state="UNKNOWN";
   head.append(el("h2",null,t(titleKey)),badge);section.append(head,el("p","queue-note",t(noteKey)));content.append(section);
 }
 function renderBudget(){
   const fixedScope=readOnly&&mayReadBudget;
   if(fixedScope){const utc=new Date(),periodStart=utc.toISOString().slice(0,7)+'-01';if(budgetSelection.kind!=='operating'||budgetSelection.periodStart!==periodStart||budgetSelection.currency!=='USD'){clearBudget();budgetSelection={kind:'operating',periodStart,currency:'USD'};}}
   const section=el("section","queue-block budget-block");
   const head=el("div","queue-heading"),summary=el("div");
   summary.append(el("h2",null,t("budget.report_title")),el("p","subline",t(fixedScope?"budget.current_scope":"budget.report_scope")));
   const badge=el("span","queue-badge");badge.setAttribute("role","status");head.append(summary,badge);section.append(head);
   const form=el("form","budget-scope"),kind=el("select"),month=el("input"),currency=el("select");
   kind.name="kind";month.name="period";currency.name="currency";month.type="month";month.min="2000-01";month.max="9999-12";
   for(const [control,key] of [[kind,"budget.select_kind"],[month,"budget.select_period"],[currency,"budget.select_currency"]]){
     const field=el("label","budget-field");field.append(el("span",null,t(key)),control);form.append(field);
     control.required=true;control.disabled=fixedScope||!account||loading||authBusy||logoutPending||typeof client?.budgetReport!=="function";
   }
   function option(select,value,title){const item=el("option",null,title);item.value=value;select.append(item)}
   option(kind,"",t("budget.choose"));for(const item of BUDGET_KINDS)option(kind,item,t(item==="operating"?"budget.operating":"budget.ad_spend"));
   option(currency,"",t("budget.choose"));for(const item of BUDGET_CURRENCIES)option(currency,item,item);
   kind.value=budgetSelection.kind;month.value=budgetSelection.periodStart.slice(0,7);currency.value=budgetSelection.currency;
   const submit=el("button","action",t("budget.read"));submit.type="submit";form.append(submit);
   const grid=el("dl","queue-grid budget-grid"),cells={};
   for(const [key,labelKey] of [["capMinor","budget.cap"],["heldMinor","budget.held"],["settledMinor","budget.settled_ledger"],
                             ["availableMinor","budget.available"],["unknownHeldMinor","budget.unknown_held"],["unknownHoldCount","budget.unknown_count"]]){
     const card=el("div","queue-cell");card.dataset.budgetKey=key;const amount=el("dd");cells[key]=amount;
     card.append(el("dt",null,t(labelKey)),amount);grid.append(card);
   }
   const warning=el("p","queue-note"),qualification=el("p","queue-note",t("budget.report_not_provider"));
   section.append(form,grid,warning,qualification);content.append(section);
   budgetRender=()=>{
     const report=!!account&&budget?.state==="AVAILABLE"?projectBudgetReport(budgetSelection,budget.report):null;
     const pending=loading||budgetLoading;
     badge.textContent=t(pending?"state.loading":report?"budget.report_verified":"budget.report_unavailable");
     badge.dataset.state=report?"AVAILABLE":"UNKNOWN";grid.setAttribute("aria-busy",String(pending));
     submit.disabled=(fixedScope?(!account||authBusy||logoutPending||typeof client?.budgetReport!=="function"):kind.disabled)||pending||!validBudgetScope(budgetSelection);
     for(const key of Object.keys(cells))cells[key].textContent=report
       ?key==="unknownHoldCount"?new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB").format(report[key]):budgetMinor(locale,report[key],report.currency)
       :t("data.no_value");
     warning.textContent=t(report?"budget.unknown_explanation":"budget.report_unknown");
   };
   function updateScope(){
     budgetSelection={kind:kind.value,periodStart:month.value?month.value+"-01":"",currency:currency.value};
     clearBudget();budgetRender?.();
   }
   form.addEventListener("change",updateScope);
   form.addEventListener("submit",event=>{event.preventDefault();void readBudget();});
   budgetRender();
 }
 function clearVault(){
   if(vaultPassword)vaultPassword.value="";
   vaultPassword=null;vaultRevision++;vault=unknown();vaultBusy=false;vaultFeedback=null;vaultConfirm=false;
 }
 function availableVault(){return !!account&&session?.mode==="cookie"&&!!activeBinding&&!logoutPending&&validProviderKeyStatus(vault);}
 async function changeVault(operation,password,capInput){
   // Clear the DOM immediately even on invalid input, permission failure,
   // navigation, uncertain network outcome or duplicate submission.
   let secret=password?.value||"";if(password)password.value="";
   if(disposed||loading||authBusy||!availableVault()||vaultBusy){secret="";return;}
   const cap=parseUsdCap(capInput?.value??"");
   if((operation==="rotate"&&(!/^sk-[A-Za-z0-9_-]{17,509}$/.test(secret)||cap===null))||
      (operation==="cap"&&cap===null)){secret="";vaultFeedback="vault.invalid";renderContent();return;}
   const binding=activeBinding,ticket=generation,revision=++vaultRevision;
   vaultBusy=true;vaultFeedback=null;vaultConfirm=false;
   let pending;
   try{
     if(operation==="rotate")pending=client.rotateProviderKey(secret,cap,binding);
     else if(operation==="cap")pending=client.setProviderCap(cap,binding);
     else if(operation==="revoke")pending=client.revokeProviderKey(binding);
   }catch{pending=null;}
   secret="";renderContent();
   const reply=await bounded(()=>pending);
   if(disposed||ticket!==generation||revision!==vaultRevision||logoutPending||activeBinding!==binding)return;
   const expected=operation==="revoke"?"REVOKED":"CONFIGURED";
   if(reply?.state!==expected||Object.keys(reply).length!==1){
     vault=unknown();vaultBusy=false;vaultFeedback="vault.uncertain";renderContent();return;
   }
   const checked=await bounded(()=>client.providerKeyStatus(binding));
   if(disposed||ticket!==generation||revision!==vaultRevision||logoutPending||activeBinding!==binding)return;
   const known=validProviderKeyStatus(checked)&&checked.configured===(operation!=="revoke")&&
      (operation==="revoke"||checked.monthlyCapMinor===cap);
   vault=known?checked:unknown();vaultBusy=false;vaultFeedback=known?"vault.success":"vault.uncertain";renderContent();
 }
 function renderVault(){
   const section=el("section","queue-block vault-block");
   const head=el("div","queue-heading"),summary=el("div");
   summary.append(el("h2",null,t("vault.title")),el("p","subline",t("vault.access_hint")));
   const allow=availableVault();
   const badge=el("span","queue-badge",t(vaultBusy?"vault.working":allow?"vault.delivery":"vault.unavailable"));
   badge.dataset.state=allow?"AVAILABLE":"UNKNOWN";if(!vaultFeedback)badge.setAttribute("role","status");head.append(summary,badge);section.append(head);
   if(vaultFeedback){const feedback=el("p","vault-feedback",t(vaultFeedback));feedback.setAttribute("role","status");section.append(feedback);}
   if(!allow){
     const refresh=el("button","action",t("vault.refresh"));refresh.type="button";refresh.disabled=!account||loading||authBusy||logoutPending||session?.mode!=="cookie";
     refresh.addEventListener("click",()=>void refreshPanel());section.append(refresh);content.append(section);return;
   }
   section.append(recordList([["vault.key_status",t(vault.configured?"vault.configured":"vault.not_configured")],
     ["vault.current_cap",vault.monthlyCapMinor===null?t("vault.no_cap"):budgetMinor(locale,vault.monthlyCapMinor,"USD")]]));
   const form=el("form","vault-form"),password=el("input"),cap=el("input");
   password.type="password";password.autocomplete="new-password";password.spellcheck=false;password.maxLength=512;
   password.setAttribute("autocapitalize","off");password.setAttribute("autocorrect","off");vaultPassword=password;
   cap.type="text";cap.inputMode="decimal";cap.autocomplete="off";cap.maxLength=17;
   cap.value=vault.monthlyCapMinor===null?"100":String(BigInt(vault.monthlyCapMinor)/100n)+"."+String(BigInt(vault.monthlyCapMinor)%100n).padStart(2,"0");
   for(const [control,labelKey] of [[password,"vault.key"],[cap,"vault.cap_input"]]){
      const field=el("label","budget-field");field.append(el("span",null,t(labelKey)),control);form.append(field);
      control.disabled=vaultBusy;
   }
   const rotate=el("button","action primary",t("vault.rotate"));rotate.type="submit";rotate.disabled=vaultBusy;
   // Use a separate class: the header's primary sign-out is not duplicated.
   rotate.className="action vault-submit";
   const update=el("button","action",t("vault.update_cap"));update.type="button";update.disabled=vaultBusy||!vault.configured;
   const revoke=el("button","action",t(vaultConfirm?"vault.confirm_revoke":"vault.revoke"));revoke.type="button";revoke.disabled=vaultBusy||!vault.configured;
   revoke.addEventListener("click",()=>{
     password.value="";
     if(!vaultConfirm){vaultConfirm=true;revoke.textContent=t("vault.confirm_revoke");return;}
     void changeVault("revoke",password,cap);
   });
   update.addEventListener("click",()=>void changeVault("cap",password,cap));
   form.addEventListener("submit",event=>{event.preventDefault();void changeVault("rotate",password,cap);});
   const actions=el("div","vault-actions");actions.append(rotate,update,revoke);form.append(actions);
   section.append(form,el("p","queue-note",t("vault.key_hint")),el("p","queue-note",t("vault.cap_suggested")),
     el("p","queue-note",t("vault.no_fallback")));content.append(section);
 }
 const refreshPanel=()=>refresh();
 function renderOwnerAssets(){
   const tr=locale==="tr",section=el("section","block"),heading=el("h2",null,tr?"Orijinal marka ve tanıtım varlıkları":"Original brand and promotional assets");heading.id="owner-asset-title";section.setAttribute("aria-labelledby",heading.id);section.append(heading,el("p","subline",tr?"Yalnız sahip erişimi. Müşteriden alınan orijinal dosyalar; üretilmiş içerik veya yayın değil.":"Owner access only. Original supplied files; not generated content or publishing."));
   if(loading||!ownerConnected||!Array.isArray(ownerAssets)||!ownerAssets.length){section.append(el("p",null,loading?(tr?"Kontrol ediliyor":"Checking"):!ownerConnected?(tr?"Sahip oturumu doğrulanmadı.":"Owner session not verified."):Array.isArray(ownerAssets)?(tr?"Özel dosyalar henüz yüklenmedi.":"Private files not yet loaded."):(tr?"Özel dosya kaydı doğrulanamadı.":"Private asset register could not be verified.")));content.append(section);return;}
   const grid=el("div","workspace");for(const a of ownerAssets){const item=el("section","block"),label=tr?a.label_tr:a.label_en;item.append(el("h3",null,label));if(a.mime==="image/png"){const image=el("img");image.alt=label;image.loading="lazy";image.width=320;image.src=a.url;item.append(image);}else{const video=el("video");video.controls=true;video.preload="none";video.playsInline=true;video.width=320;video.src=a.url;video.setAttribute("aria-label",label);item.append(video);}const link=el("a",null,tr?"Orijinali aç":"Open original");link.href=a.url;link.target="_blank";link.rel="noopener noreferrer";item.append(link);grid.append(item);}
   section.append(grid);content.append(section);
 }
 function renderOwnerRegister(){
   const tr=locale==="tr", title=tr?"Müşteri bilgi ve erişim kaydı":"Customer source and access register";
   const section=el("section","block");const heading=el("h2",null,title);heading.id="owner-source-register-title";section.setAttribute("aria-labelledby",heading.id);
   section.append(heading,el("p","subline",tr?"Yalnızca kayıtlı kanıtlar. Etkileşimli erişim, API erişimi ve alınan bilgiler ayrı gösterilir. Gerçek sağlayıcı verisi veya uygulama entegrasyonu değildir.":"Recorded evidence only. Interactive access, API access and received information are separate. This is not live provider data or application integration."));
   if(!loading&&ownerConnected&&ownerFirebase){const verified=ownerFirebase.state==="PROJECT_METADATA_VERIFIED";section.append(el("p",null,verified?(tr?"Firebase proje meta verisi API ile doğrulandı; GA4 analitiği doğrulanmadı.":"Firebase project metadata verified by API; GA4 analytics not verified."):(tr?"Firebase proje API bağlantısı doğrulanmadı.":"Firebase project API connection not verified.")));if(verified)section.append(el("p",null,new Date(ownerFirebase.asOf*1000).toISOString()));}
   if(loading||!ownerConnected||!Array.isArray(ownerRegister)||!ownerRegister.length){const notice=el("p",null,loading?(tr?"Kontrol ediliyor":"Checking"):!ownerConnected?(tr?"Sahip oturumu doğrulanmadı.":"Owner session not verified."):Array.isArray(ownerRegister)?(tr?"Kayıtlı kaynak kanıtı yok.":"No recorded source evidence."):(tr?"Kaynak kaydı doğrulanamadı.":"Source register could not be verified."));notice.setAttribute("role","status");section.append(notice);content.append(section);return;}
   const labels={received:["Alındı","Received"],requested:["İstendi","Requested"],pending:["Bekliyor","Pending"],not_received:["Alınmadı","Not received"],not_applicable:["Uygulanamaz","Not applicable"],verified:["Kanıtla doğrulandı","Evidence verified"],invite_expired:["Davet süresi dolmuş","Invitation expired"],sign_in_rejected:["Giriş reddedildi","Sign-in rejected"],not_verified:["Doğrulanmadı","Not verified"],pending_smoke:["Gerçek bağlantı testi bekliyor","Real connection test pending"],source_verified:["Kaynakla doğrulandı","Source verified"],reported:["Bildirildi","Reported"]};
   const state=x=>labels[x]?.[tr?0:1]||labels.not_verified[tr?0:1];
   const list=el("div","workspace");for(const r of ownerRegister){const card=el("section","block");card.append(el("h3",null,tr?r.label_tr:r.label_en));const dl=el("dl");for(const [k,v] of [[tr?"Bilgi":"Information",state(r.information)],[tr?"Etkileşimli erişim":"Interactive access",state(r.interactive)],[tr?"API erişim kanıtı":"API access evidence",state(r.api)],[tr?"Kanıt":"Evidence",state(r.evidence)],[tr?"Kontrol zamanı (UTC)":"Evidence time (UTC)",r.as_of]]){const d=el("div");d.append(el("dt",null,k),el("dd",null,v));dl.append(d)}card.append(dl);
     if(r.plans.length){const area=el("section","block");area.append(el("h4",null,tr?"Müşteri alımındaki abonelik fiyatları (canlı mağaza fiyatı değil)":"Customer intake subscription prices (not live store prices)"));const planList=el("dl");const money=new Intl.NumberFormat(tr?"tr-TR":"en-US",{style:"currency",currency:"USD"});for(const plan of r.plans){const row=el("div");row.append(el("dt",null,`${plan.months} ${tr?"ay":"month(s)"}`),el("dd",null,money.format(plan.amount_cents/100)));planList.append(row)}area.append(planList);card.append(area);}
     if(r.markets.length){const area=el("section","block");area.append(el("h4",null,tr?"Alımda belirtilen pilot pazarlar":"Pilot markets from intake"));const ul=el("ul");let names;try{names=new Intl.DisplayNames([tr?"tr":"en"],{type:"region"})}catch{}for(const code of r.markets)ul.append(el("li",null,names?.of(code)||code));area.append(ul);card.append(area);}
     if(r.links.length){const area=el("section","block");area.append(el("h4",null,tr?"Onaylı resmi bağlantılar":"Approved official links"));const ul=el("ul");for(const item of r.links){const li=el("li"),anchor=el("a",null,tr?item.tr:item.en);anchor.href=item.url;anchor.rel="noopener noreferrer";anchor.target="_blank";li.append(anchor);ul.append(li)}area.append(ul);card.append(area);}
     if(r.facts.length){const ul=el("ul");for(const f of r.facts)ul.append(el("li",null,tr?f.tr:f.en));card.append(ul);}list.append(card);}
   section.append(list);content.append(section);
 }
 function renderContent(){
   if(vaultPassword)vaultPassword.value="";vaultPassword=null;vaultConfirm=false;
   budgetRender=null;profileRender=null;ga4Render=null;strategyRender=null;a13Render=null;gmRender=null;finalGMRender=null;gmDraftRender=null;extRender=null;sourceRender=null;
   for(const name of VIEWS)navButtons[name].b.setAttribute("aria-pressed",String(view===name));
   content.replaceChildren();const title=el("h1",null,t("nav."+view));title.id="view-title";title.tabIndex=-1;
   content.append(title,el("p","subline",t("panel.connection_notice")));
   if(ownerMode&&(view==="overview"||view==="connections"))renderOwnerRegister();
   if(ownerMode&&(view==="overview"||view==="creative"))renderOwnerAssets();
   if(view==="strategy"){if(readOnly&&!mayAsk)renderClosed("strategy.title","closed.strategy");else{strategyRender=renderStrategy(content,{t,...strategyView(),narrow:readOnly,onSubmit:()=>void submitStrategy(),onRead:()=>void readAsked()});if(!askedTried)void readAsked();}gmRender=renderGMReadiness(content,{t,enabled:gmEnabled(),loading:gmLoading,readiness:gm,onRead:()=>void readGM()});finalGMRender=renderGMFinalStatus(content,{t,enabled:finalGMEnabled(),loading:finalGMLoading,finalStatus:finalGM,onRead:()=>void readFinalGM()});gmDraftRender=renderGMCustomerDraft(content,{t,locale,enabled:gmDraftEnabled(),loading:gmDraftLoading,draft:gmDraft,onRead:()=>void readGMDraft()});a13Render=renderA13Analysis(content,{t,locale,enabled:a13Enabled(),loading:a13Loading,analysis:a13,onRead:()=>void readA13()});return;}
   if(view==="reports"){ga4Render=renderGA4Observation(content,{t,locale,enabled:ga4Enabled(),loading:ga4Loading,observation:ga4,onRead:()=>void readGA4()});extRender=renderGA4Extended(content,{t,locale,enabled:extEnabled(),loading:extLoading,kind:extKind,report:ext,onSelect:selectExt,onRead:()=>void readExt()});return;}
   if(view==="connections"){renderSources();if(readOnly)renderClosed("vault.title","closed.vault");else renderVault();return;}
   if(view==="budget"){if(readOnly&&!mayReadBudget)renderClosed("budget.report_title","closed.budget");else renderBudget();return;}
   if(view==="profiles"){profileRender=renderProfiles(content,{t,locale,enabled:profileEnabled(),kind:profileKind,version:profileVersion,loading:profileLoading,profile,onScope:setProfileScope,onRead:(k,v)=>void readProfile(k,v)});return;}
   if(view==="agents"&&readOnly){renderClosed("panel.queue_title","closed.queue");return;}
   if(view==="agents"){
     const section=el("section","queue-block");
     const head=el("div","queue-heading"),summary=el("div");
     summary.append(el("h2",null,t("panel.queue_title")),el("p","subline",t("panel.queue_scope")));
     const available=!!account&&queue?.state==="AVAILABLE"&&validQueueCounts(queue.counts);
     const badge=el("span","queue-badge",loading?t("state.loading"):available?t("panel.queue_verified"):t("panel.queue_unknown"));
     badge.dataset.state=available?"AVAILABLE":"UNKNOWN";badge.setAttribute("role","status");
     head.append(summary,badge);section.append(head);
     const grid=el("dl","queue-grid");
     const numeric=new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB",{maximumFractionDigits:0});
     for(const key of QUEUE_KEYS){
       const card=el("div","queue-cell");card.dataset.queueKey=key;
       card.append(el("dt",null,jobLabel(locale,key.toUpperCase())),el("dd",null,available?numeric.format(queue.counts[key]):t("data.no_value")));
       grid.append(card);
     }
     section.append(grid,el("p","queue-note",t(available?"panel.queue_not_agents":"panel.queue_missing")));
     content.append(section);return;
   }
   if(view!=="overview"){
     const box=el("div","notice");box.setAttribute("role","status");box.append(el("h2",null,t("panel.section_unavailable")),el("p",null,t("panel.section_unavailable_hint")));content.append(box);return;
   }
   if(readOnly){renderClosed("panel.snapshot_details","closed.snapshot");return;}
   const grid=el("div","workspace"),acct=el("section","block"),evidence=el("section","block");
   acct.append(el("h2",null,t("panel.account_details")));
   acct.append(recordList([["panel.account_name",account?.name||t("data.no_value")],["panel.account_id",account?.id||t("data.no_value")]]));
   evidence.append(el("h2",null,t("panel.snapshot_details")));
   const found=snapshot?.state==="AVAILABLE"&&safeObject(snapshot.snapshot)&&validString(snapshot.snapshot.name,128)&&Number.isSafeInteger(snapshot.snapshot.version)&&snapshot.snapshot.version>0;
   evidence.append(recordList([["panel.snapshot_name",found?snapshot.snapshot.name:t("data.no_value")],["panel.snapshot_version",found?String(snapshot.snapshot.version):t("data.no_value")]]));
   evidence.append(el("p",null,t("panel.snapshot_unknown")));
   grid.append(acct,evidence);content.append(grid);
 }
 function render(){
   if(disposed)return;document.documentElement.lang=locale;
   skip.textContent=t("panel.skip");subtitle.textContent=t("app.customer");lang.setAttribute("aria-label",t("language.label"));
   for(const code of ["tr","en"]){langButtons[code].setAttribute("aria-pressed",String(locale===code));langButtons[code].setAttribute("aria-label",t("language."+code))}
   refreshButton.textContent=t("action.refresh");refreshButton.disabled=loading||authBusy;main.setAttribute("aria-busy",String(loading));
   authButton.textContent=t(account||logoutPending?"auth.sign_out":"auth.sign_in");authButton.disabled=loading||authBusy||(logoutPending&&session?.mode!=="cookie")||typeof session?.[account||logoutPending?"signOut":"signIn"]!=="function"||(!account&&!logoutPending&&session?.mode==="cookie"&&session.canSignIn!==true);
   // A closed sign-in says so; it does not look like a button that is broken.
   if(!account&&!logoutPending&&!loading&&!authBusy&&authButton.disabled)authButton.textContent=t("auth.sign_in_closed");
   if(ownerMode){
     const tr=locale==="tr";subtitle.textContent=tr?"Sahip paneli":"Owner panel";
     authButton.textContent=ownerConnected?(tr?"Sahip çıkışı":"Owner sign out"):(tr?"Sahip girişi":"Owner sign in");authButton.disabled=loading||authBusy;
     const row=status.owner_assurance;row.dt.textContent=tr?"Sahip oturumu":"Owner session";row.dd.dataset.state=ownerConnected?"READY":"AUTH_REQUIRED";
     row.value.textContent=!ownerChecked||loading?(tr?"Kontrol ediliyor":"Checking"):ownerConnected?(tr?"Kullanıcı adı ve şifre · Müşteri MFA değil":"Username and password · Not customer MFA"):(tr?"Sahip oturumu doğrulanamadı":"Owner session not verified");
     const banner=document.getElementById("smarton-owner-assurance");if(banner){banner.textContent=ownerConnected?(tr?"Sahip girişi doğrulandı. Müşteri verisi, MFA ve sağlayıcılar kapalıdır.":"Owner sign-in verified. Customer data, MFA and providers are disabled."):(tr?"Sahip oturumu doğrulanmadı. Müşteri verisi ve işlemler kapalıdır.":"Owner session unverified. Customer data and actions are disabled.");}
   }
   sidebar.setAttribute("aria-label",t("panel.navigation"));
   for(const name of VIEWS)navButtons[name].title.textContent=t("nav."+name);
   stateRow("service",loading?"LOADING":health.state,loading?t("state.loading"):label(health.state));
   stateRow("readiness",loading?"LOADING":ready.state,loading?t("state.loading"):label(ready.state));
   stateRow("connected_account",loading?"LOADING":account?"READY":"AUTH_REQUIRED",loading?t("state.loading"):logoutPending?t("panel.logout_pending"):account?.verifiedSession?t("panel.verified_session"):account?.name||t("panel.unconnected"));
   footer.textContent=t("panel.service_notice");renderContent();
 }
 async function verifyLogout(){
   if(disposed||authBusy||!logoutPending||!logoutConfirmed)return;
   const ticket=++generation;
   const result=await boundedResult(()=>session?.getAccount());
   if(disposed||!logoutPending||ticket!==generation)return;
   // Only the provider's explicit account-absent resolution is confirmation.
   // Timeout, rejection, malformed state and undefined must keep the gate.
   if(!result.ok||result.value!==null){render();return;}
   logoutPending=false;logoutConfirmed=false;clearStrategy(true);await refresh();
 }
 async function accountBinding(){
   if(session?.mode==="cookie"){
     const value=await session.getAccount();
     return {value,binding:await session.getViewTag?.()};
   }
   const before=await session?.getSessionToken();
   const value=await session?.getAccount();
   const after=await session?.getSessionToken();
   return {value,binding:before===after?before:null};
 }
 async function refresh(){
   if(disposed||authBusy)return;
   if(ownerMode){if(!ownerVisible()){invalidateOwner();return;}const ticket=++generation;loading=true;ownerConnected=false;ownerRegister=null;ownerAssets=null;ownerFirebase=null;render();const value=await bounded(()=>readOwner?.());if(disposed||ticket!==generation)return;const [rows,assets]=value===true?await Promise.all([bounded(()=>readOwnerRegister?.()),bounded(()=>readOwnerAssets?.())]):[null,null];if(disposed||ticket!==generation)return;const current=value===true?await bounded(()=>readOwner?.()):false;if(disposed||ticket!==generation||!ownerVisible())return;ownerConnected=current===true;ownerChecked=true;ownerRegister=ownerConnected&&Array.isArray(rows?.rows)?rows.rows:null;ownerFirebase=ownerConnected&&ownerRegister?rows.firebase:null;ownerAssets=ownerConnected&&Array.isArray(assets)?assets:null;loading=false;render();return;}
   if(logoutPending){await verifyLogout();return;}
   const ticket=++generation;suspendStrategy();loading=true;account=null;snapshot=null;queue=unknown();clearBudget();clearVault();clearProfile(true);clearGA4();clearA13();clearGM();clearSources();activeBinding=null;render();
   const [h,r,identity]=await Promise.all([bounded(()=>client?.health()),bounded(()=>client?.readiness()),bounded(accountBinding)]);
   const a=identity?.value;
   if(disposed||ticket!==generation)return;
   let nextAccount=null,nextSnapshot=null,nextQueue=unknown(),nextVault=unknown();
   if(session?.mode==="cookie"&&safeObject(a)&&a.verified===true&&a.verifiedSession===true){
      nextAccount={verifiedSession:true};
   }else if(safeObject(a)&&a.verified===true&&validString(a.displayName)&&validString(a.displayId,72)){
      nextAccount={name:a.displayName,id:a.displayId};
      const ref=readOnly?null:await bounded(()=>session?.getSnapshotReference());
      if(disposed||ticket!==generation)return;
      if(safeObject(ref)&&validString(ref.name,128)&&Number.isSafeInteger(ref.version)&&ref.version>0){
        nextSnapshot=await bounded(()=>client?.snapshot(ref.name,ref.version));
        if(disposed||ticket!==generation)return;
      }
   }
   if(!readOnly&&nextAccount&&typeof client?.queueStatus==="function"&&typeof identity.binding==="string"&&identity.binding){
     nextQueue=await bounded(()=>client.queueStatus(identity.binding));
     const latest=await bounded(()=>session?.mode==="cookie"?session.getViewTag?.():session?.getSessionToken());
     if(latest!==identity.binding)nextQueue=unknown();
     if(disposed||ticket!==generation||logoutPending)return;
   }
   if(!readOnly&&nextAccount&&session?.mode==="cookie"&&typeof client?.providerKeyStatus==="function"&&typeof identity.binding==="string"&&identity.binding){
     const checked=await bounded(()=>client.providerKeyStatus(identity.binding));
     if(disposed||ticket!==generation||logoutPending)return;
     const latest=await bounded(()=>session.getViewTag?.());
     if(latest===identity.binding&&validProviderKeyStatus(checked))nextVault=checked;
   }
   if(disposed||ticket!==generation||logoutPending)return;
   // Commit a complete generation atomically; late prior-session reads cannot
   // mutate state even when locale/navigation causes an unrelated rerender.
   health=safeObject(h)&&typeof h.state==="string"?h:unknown();
   ready=safeObject(r)&&typeof r.state==="string"?r:unknown();
   account=nextAccount;snapshot=nextSnapshot;queue=nextQueue;vault=nextVault;activeBinding=nextAccount&&typeof identity?.binding==="string"?identity.binding:null;bindStrategy(activeBinding);loading=false;render();
 }
 if(typeof session?.subscribe==="function"){try{const off=session.subscribe(event=>{if(logoutPending&&event?.signedOut===true)logoutConfirmed=true;void refresh()});if(typeof off==="function")unsubscribe=off;else session=null;}catch{session=null;}}
 if(ownerMode){ownerTimer=setInterval(()=>{if(ownerVisible())void refresh();else invalidateOwner();},30000);document.addEventListener("visibilitychange",ownerVisibility);window.addEventListener("pageshow",ownerPageShow);window.addEventListener("pagehide",ownerPageHide);}
 render();void refresh();
 return Object.freeze({refresh,destroy(){disposed=true;if(ownerTimer!==null)clearInterval(ownerTimer);document.removeEventListener("visibilitychange",ownerVisibility);window.removeEventListener("pageshow",ownerPageShow);window.removeEventListener("pagehide",ownerPageHide);ownerRegister=null;ownerAssets=null;ownerFirebase=null;ownerConnected=false;generation++;clearVault();clearProfile(true);clearGA4();clearA13();clearGM();clearSources();suspendStrategy();try{unsubscribe?.()}finally{root.replaceChildren();}}});
}


