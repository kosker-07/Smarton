const q=id=>document.getElementById(id);
const words={
 tr:{title:"GPT bağlantısı",intro:"Yalnızca yetkili müşteri yöneticisi. Anahtar sunucuda şifrelenir ve tekrar gösterilmez. İşlem model çalıştırmaz.",keylabel:"Yeni API anahtarı",caplabel:"Aylık GPT limiti (USD)",consenttext:"Bu müşteri anahtarını ve belirtilen GPT ayırmasını onaylıyorum. Gerçek harcama ayrıca yetki gerektirir.",revoketext:"Mevcut anahtarı iptal etmek istiyorum.",rotate:"Anahtarı kaydet / değiştir",capbutton:"Limiti güncelle",revoke:"İptal et",reload:"Durumu yenile",back:"Müşteri paneli",waiting:"Kontrol ediliyor.",saved:"Bağlantı ayarı kaydedilmiş.",none:"Henüz anahtar kaydedilmemiş.",limit:"Kayıtlı limit",without:"Limit yok; harcama kapalı.",denied:"İşlem doğrulanamadı veya yetki/limit eksik. Tekrar göndermeden önce durumu yenileyin.",invalid:"Geçerli bir USD limiti ve açık onay gerekir.",confirm:"İptal için onay kutusunu işaretleyin."},
 en:{title:"GPT connection",intro:"Authorized customer administrator only. The key is encrypted on the server and never shown again. This operation does not execute a model.",keylabel:"New API key",caplabel:"Monthly GPT allocation (USD)",consenttext:"I approve this customer key and the specified GPT allocation. Real spend requires separate authorization.",revoketext:"I intend to revoke the current key.",rotate:"Save / rotate key",capbutton:"Update allocation",revoke:"Revoke",reload:"Refresh status",back:"Customer panel",waiting:"Checking.",saved:"Connection settings are saved.",none:"No key has been saved.",limit:"Recorded allocation",without:"No allocation; spending is disabled.",denied:"Could not verify the operation, authorization or allocation. Refresh status before retrying.",invalid:"Provide a valid USD allocation and explicit approval.",confirm:"Select the revocation confirmation."}
};
let lang="tr",view=null,configured=false,cap=null,busy=false;
const w=()=>words[lang];
function langRender(){
 document.documentElement.lang=lang;
 for(const id of ["title","intro","keylabel","caplabel","consenttext","revoketext","rotate","capbutton","revoke","reload","back"])q(id).textContent=w()[id];
 q("language").textContent=lang==="tr"?"EN":"TR";
}
function controls(active){
 for(const id of ["key","cap","consent","rotate","capbutton","revoke","confirmrevoke"])q(id).disabled=(!active||busy);
 if(active&&!busy){q("capbutton").disabled=!configured;q("revoke").disabled=!configured;q("confirmrevoke").disabled=!configured;}
 q("reload").disabled=busy;
}
function showStatus(){
 const t=cap===null?w().without:w().limit+": USD "+Math.floor(cap/100)+"."+String(cap%100).padStart(2,"0");
 q("status").textContent=(configured?w().saved:w().none)+" "+t;
}
function minor(value){
 if(!/^(0|[1-9][0-9]{0,10})(\.[0-9]{1,2})?$/.test(value))return null;
 const [whole,fraction=""]=value.split(".");
 const n=Number(whole)*100+Number(fraction.padEnd(2,"0"));
 return Number.isSafeInteger(n)&&n>0?n:null;
}
async function call(path,body){
 const headers=body===undefined?{}:{"Content-Type":"application/json","X-SMARTON-Key-CSRF":"1","X-SMARTON-Key-View":view};
 const response=await fetch("/customer/keys/"+path,{method:body===undefined?"GET":"POST",credentials:"same-origin",cache:"no-store",redirect:"error",headers,body:body===undefined?undefined:JSON.stringify(body)});
 if(!response.ok)throw Error("unavailable");
 return response.json();
}
async function refresh(){
 busy=true;view=null;controls(false);q("key").value="";q("consent").checked=false;q("confirmrevoke").checked=false;q("status").textContent=w().waiting;
 try{
  const v=await call("status");
  if(typeof v.configured!=="boolean"||!(v.monthlyCapMinor===null||Number.isSafeInteger(v.monthlyCapMinor))||typeof v.viewTag!=="string"||!/^[a-f0-9]{64}$/.test(v.viewTag))throw Error("unavailable");
  configured=v.configured;cap=v.monthlyCapMinor;view=v.viewTag;
  q("cap").value=cap===null?"":Math.floor(cap/100)+"."+String(cap%100).padStart(2,"0");
  showStatus();
 }catch{view=null;q("status").textContent=w().denied;}
 finally{busy=false;controls(view!==null);}
}
async function act(op){
 if(busy||!view)return;
 let payload;
 if(op==="revoke"){
  if(!q("confirmrevoke").checked){q("status").textContent=w().confirm;return;}
  payload={confirmRevoke:true};
 }else{
  const n=minor(q("cap").value);
  if(n===null||!q("consent").checked){q("status").textContent=w().invalid;return;}
  payload={monthlyCapMinor:n,consent:true};
  if(op==="rotate"){
   if(!/^sk-[A-Za-z0-9_-]{17,509}$/.test(q("key").value)){q("key").value="";q("status").textContent=w().invalid;return;}
   payload.apiKey=q("key").value;
  }
 }
 q("key").value="";q("consent").checked=false;q("confirmrevoke").checked=false;
 busy=true;controls(false);
 try{await call(op,payload);payload=null;busy=false;await refresh();}
 catch{payload=null;view=null;busy=false;controls(false);q("status").textContent=w().denied;}
}
q("language").addEventListener("click",()=>{lang=lang==="tr"?"en":"tr";langRender();if(view&&!busy)showStatus();});
q("rotate").addEventListener("click",()=>act("rotate"));
q("capbutton").addEventListener("click",()=>act("cap"));
q("revoke").addEventListener("click",()=>act("revoke"));
q("reload").addEventListener("click",refresh);
langRender();refresh();
