import {PROFILE_KINDS,projectCustomerProfile} from "./api.mjs";
const TAG=/^[a-f0-9]{64}$/;
export function profileProjection(kind,reply,version=null){
 if(reply?.state!=="AVAILABLE"||Object.keys(reply).length!==2)return null;
 const p=reply.profile;
 if(!p||typeof p!=="object"||Object.keys(p).length!==6)return null;
 const projected=projectCustomerProfile(kind,{kind:p.kind,version:p.version,source_key:p.sourceKey,
   payload_sha256:p.payloadSha256,valid_until:p.validUntil,payload:p.payload},version);
 return projected&&projected.validUntil>Math.floor(Date.now()/1000)?projected:null;
}
export function validProfileBinding(binding){return typeof binding==="string"&&TAG.test(binding);}
function el(tag,cls,txt){const node=document.createElement(tag);if(cls)node.className=cls;if(txt!==undefined)node.textContent=txt;return node;}
export function renderProfiles(content,{t,locale,enabled,kind,version,loading,profile,onScope,onRead}){
 const section=el("section","queue-block profile-block");
 const title=el("h2",null,t("profile.title"));section.append(title,el("p","subline",t("profile.scope")));
 const form=el("form","budget-scope profile-scope"),select=el("select"),input=el("input");
 select.name="profile-kind";input.name="profile-version";input.type="text";input.inputMode="numeric";input.maxLength=16;
 for(const k of PROFILE_KINDS){const option=el("option",null,t("profile.kind."+k));option.value=k;select.append(option);}
 select.value=kind;input.value=version;select.disabled=input.disabled=!enabled;
 for(const [control,name] of [[select,"profile.kind"],[input,"profile.version_optional"]]){
   const label=el("label","budget-field");label.append(el("span",null,t(name)),control);form.append(label);
 }
 const submit=el("button","action",t("profile.read"));submit.type="submit";submit.disabled=!enabled||loading;
 form.append(submit);section.append(form);
 const status=el("p","queue-note",t(loading?"state.loading":profile?"profile.verified":"profile.unavailable"));
 status.setAttribute("role","status");section.append(status);
 const rows=el("dl","profile-records");rows.setAttribute("aria-busy",String(loading));
 if(profile){
   const vals=[["profile.version",String(profile.version)],["profile.source",profile.sourceKey],
      ...Object.entries(profile.payload).map(([key,value])=>["profile.field."+key,typeof value==="number"?
       new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB",{maximumFractionDigits:12}).format(value):String(value)])];
   for(const [key,value] of vals){const item=el("div");item.append(el("dt",null,t(key)),el("dd",null,value));rows.append(item);}
 }
 section.append(rows,el("p","queue-note",t("profile.read_only")));
 function update(){onScope(select.value,input.value);}
 select.addEventListener("change",update);input.addEventListener("input",update);
 form.addEventListener("submit",event=>{event.preventDefault();onRead(select.value,input.value);});
 content.append(section);
 // Keep the form stable during editing. Only update transient status/result.
 return {update({loading,profile,enabled}){submit.disabled=!enabled||loading;select.disabled=input.disabled=!enabled;
   status.textContent=t(loading?"state.loading":profile?"profile.verified":"profile.unavailable");
   rows.replaceChildren();rows.setAttribute("aria-busy",String(loading));
   if(profile){for(const [key,value] of [["profile.version",String(profile.version)],["profile.source",profile.sourceKey],
      ...Object.entries(profile.payload).map(([key,value])=>["profile.field."+key,typeof value==="number"?
       new Intl.NumberFormat(locale==="tr"?"tr-TR":"en-GB",{maximumFractionDigits:12}).format(value):String(value)])]){
      const item=el("div");item.append(el("dt",null,t(key)),el("dd",null,value));rows.append(item);}}
 }};
}
