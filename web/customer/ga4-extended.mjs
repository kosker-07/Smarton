import {GA4_REPORT_KINDS,GA4_REPORT_METRICS,projectGA4Report} from './api.mjs';
export function extendedProjection(kind,reply){return reply?.state==='AVAILABLE'&&Object.keys(reply).length===2?projectGA4Report(kind,reply.report):null;}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}
const TR={"Direct":"Doğrudan","Organic Search":"Organik arama","Paid Search":"Ücretli arama","Organic Social":"Organik sosyal","Paid Social":"Ücretli sosyal","Referral":"Yönlendirme","Email":"E-posta","Display":"Görüntülü reklam","Organic Video":"Organik video","Paid Video":"Ücretli video","Affiliates":"İş ortakları","Audio":"Ses","SMS":"SMS","Mobile Push Notifications":"Mobil bildirim","Organic Shopping":"Organik alışveriş","Paid Shopping":"Ücretli alışveriş","Cross-network":"Ağlar arası","Paid Other":"Diğer ücretli","Unassigned":"Atanmamış"};
export function renderGA4Extended(content,{t,locale,enabled,loading,kind,report,onSelect,onRead}){
 const section=el('section','queue-block ga4-ext-block');section.dataset.ga4Extended='1';
 const header=el('div','queue-heading'),title=el('div');title.append(el('h2',null,t('ga4ext.title')),el('p','subline',t('ga4ext.scope')));
 const btn=el('button','action',t('ga4ext.read'));btn.type='button';btn.addEventListener('click',onRead);header.append(title,btn);section.append(header);
 const choices=el('div','ga4-ext-choices');choices.setAttribute('role','group');choices.setAttribute('aria-label',t('ga4ext.choose'));const buttons={};
 for(const k of GA4_REPORT_KINDS){const b=el('button','action',t('ga4ext.'+k));b.type='button';b.dataset.ga4Report=k;b.addEventListener('click',()=>onSelect(k));choices.append(b);buttons[k]=b;}
 const note=el('p','queue-note');note.setAttribute('role','status');const periods=el('div','ga4-ext-periods');section.append(choices,note,periods,el('p','queue-note',t('ga4ext.disclaimer')));content.append(section);
 const number=new Intl.NumberFormat(locale==='tr'?'tr-TR':'en-GB',{maximumFractionDigits:0});
 // Keep fractional key-event values exact in display, avoiding JS float rounding at the safe integer boundary.
 function micros(n){const v=BigInt(n),whole=v/1000000n,frac=String(v%1000000n).padStart(6,'0').replace(/0+$/,'');return number.format(whole)+(frac?(locale==='tr'?',':'.')+frac:'');}
 function update({enabled,loading,kind,report}){
  const value=report?projectGA4Report(kind,report):null;btn.disabled=!enabled||loading;
  for(const k of GA4_REPORT_KINDS){buttons[k].disabled=!enabled;buttons[k].setAttribute('aria-pressed',String(k===kind));}
  note.textContent=t(loading?'state.loading':value?'ga4.observed':'ga4ext.unavailable');periods.setAttribute('aria-busy',String(loading));periods.replaceChildren();
  if(!value)return;
  const stamp=el('p','queue-note',t('ga4.asof')+': '+new Date(value.asOf*1000).toISOString().replace('T',' ').replace('.000Z','Z'));periods.append(stamp);
  for(const period of ['current','previous']){
   const block=el('section','ga4-ext-period');block.dataset.ga4Period=period;block.append(el('h3',null,t('ga4ext.'+period)),el('p','subline',value[period+'Start']+' – '+value[period+'End']));
   const grid=el('div','ga4-ext-grid');for(const row of value[period]){
    const article=el('article','queue-cell ga4-ext-card');article.dataset.ga4Group=row.group;
    const name=row.group==='all'?t('ga4ext.total'):locale==='tr'&&kind==='channels'?TR[row.group]:row.group;article.append(el('h4',null,name));const dl=el('dl','ga4-ext-metrics');
    for(const metric of GA4_REPORT_METRICS){const wrap=el('div'),dt=el('dt',null,t('ga4ext.'+metric)),dd=el('dd',null,metric==='keyEventsMicros'?micros(row[metric]):number.format(row[metric]));dd.dataset.ga4Metric=metric;wrap.append(dt,dd);dl.append(wrap);}
    article.append(dl);grid.append(article);
   }block.append(grid);periods.append(block);
  }
 }
 update({enabled,loading,kind,report});return {update};
}
