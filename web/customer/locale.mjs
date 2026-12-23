// Customer-facing locale contract, not demo HTML. No network or fake values.
const copy = {
  en: {
    "strategy.title":"Strategy draft request",
    "strategy.scope":"Request admission to SMARTon’s strategy queue. This does not generate or publish a draft in the browser.",
    "strategy.request":"Request strategy draft",
    "strategy.no_retry":"One request per verified session in this tab. No automatic retry; if the outcome is uncertain, check queue status before starting a new session.",
    "strategy.not_draft":"Queued means accepted for processing only, not generated, published or funded.",
    "strategy.state.IDLE":"Ready to request",
    "strategy.state.PENDING":"Submitting request",
    "strategy.state.QUEUED":"Queued only",
    "strategy.state.DUPLICATE":"Existing request; do not resubmit",
    "strategy.state.UNKNOWN":"Request outcome unknown; do not resubmit",
    "strategy.state.DENIED":"Request denied",
    "strategy.state.UNAVAILABLE":"Request unavailable",

    "ga4.title":"GA4 sessions",
    "ga4.scope":"Latest approved, recorded observation. This does not make a new provider request.",
    "ga4.read":"View observation",
    "ga4.unavailable":"No verified observation available",
    "ga4.observed":"Observed, not final",
    "ga4.sessions":"Sessions",
    "ga4.day":"Reporting date (property-local)",
    "ga4.asof":"Observed at (UTC)",
    "ga4.disclaimer":"Missing or denied data is unavailable, not zero. Recorded sessions are not a final report or live activity.",

    "nav.profiles":"Marketing profiles",
    "profile.title":"Approved marketing profiles",
    "profile.scope":"Choose a profile and optionally a specific version.",
    "profile.kind":"Profile category",
    "profile.version_optional":"Version (leave blank for latest)",
    "profile.read":"View profile",
    "profile.verified":"Verified profile response",
    "profile.unavailable":"Profile unavailable or not selected",
    "profile.read_only":"Read-only marketing information. No campaign or spend is activated.",
    "profile.version":"Version",
    "profile.source":"Source reference",
    "profile.kind.product":"Product",
    "profile.kind.brand":"Brand",
    "profile.kind.market":"Market",
    "profile.kind.price":"Price",
    "profile.kind.goal":"Goal",
    "profile.field.title":"Title",
    "profile.field.description":"Description",
    "profile.field.price_cents":"Price (minor units)",
    "profile.field.currency":"Currency",
    "profile.field.age_min":"Minimum age",
    "profile.field.age_max":"Maximum age",
    "profile.field.name":"Name",
    "profile.field.slogan":"Slogan",
    "profile.field.logo_ref":"Logo reference",
    "profile.field.primary_color":"Primary color",
    "profile.field.region":"Region",
    "profile.field.language":"Language",
    "profile.field.segment":"Segment",
    "profile.field.size":"Market size",
    "profile.field.denominator":"Price per",
    "profile.field.interval":"Interval",
    "profile.field.registrations":"Registrations",
    "profile.field.completions":"Completions",
    "profile.field.subscribers":"Subscribers",
    "profile.field.retention":"Retention (%)",

    "app.name":"SMARTon", "app.customer":"Customer panel", "language.label":"Language",
    "panel.skip":"Skip to content", "panel.navigation":"Customer navigation", "panel.service":"Service",
    "panel.readiness":"Operational readiness", "panel.connected_account":"Verified account", "panel.connection_notice":"Only verified data and permissions are displayed.",
    "panel.section_unavailable":"This section is not connected to a verified service.",
    "panel.section_unavailable_hint":"No metrics, active agents or campaigns are inferred from missing data.",
    "panel.account_details":"Account details", "panel.account_name":"Name", "panel.account_id":"Account ID",
    "panel.snapshot_details":"Evidence snapshot", "panel.snapshot_name":"Snapshot", "panel.snapshot_version":"Version",
    "panel.snapshot_unknown":"Source and reporting period have not been verified; no report value is displayed.",
    "panel.service_notice":"The panel does not execute campaigns or spend funds. Routine strategy is owned by SMARTon.",
    "panel.unconnected":"Account not connected", "panel.verified_session":"Verified session",
    "vault.title":"Customer API key settings", "vault.delivery":"Authorized delivery mode",
    "vault.unavailable":"Delivery settings unavailable", "vault.access_hint":"Only an authorized customer administrator can manage the delivery key.",
    "vault.configured":"Configured", "vault.not_configured":"Not configured", "vault.key_status":"API key status",
    "vault.current_cap":"Current monthly USD cap", "vault.no_cap":"No approved cap; paid dispatch stopped",
    "vault.key":"New customer API key", "vault.cap_input":"Monthly cap (USD)", "vault.cap_suggested":"Suggested: USD 100 total monthly budget (server + model). Actual model allocation is enforced by the server; not active until confirmed.",
    "vault.key_hint":"Enter the customer-owned key. It is never displayed again.",
    "vault.rotate":"Save / rotate key", "vault.update_cap":"Update cap", "vault.revoke":"Revoke key", "vault.confirm_revoke":"Confirm key revocation",
    "vault.working":"Submitting", "vault.success":"Change confirmed; settings verified.",
    "vault.invalid":"Enter a valid key and a positive USD cap.", "vault.uncertain":"Change or permission not verified. Refresh settings; do not repeat blindly.",
    "vault.refresh":"Refresh settings", "vault.no_fallback":"No alternate key or developer connection is used.",
    "panel.queue_title":"Job queue status", "panel.queue_scope":"Current job counts for your authorized account only.",
    "panel.queue_verified":"Verified response", "panel.queue_unknown":"Queue status unavailable",
    "panel.queue_not_agents":"Job counts are not active-agent counts, model throughput or campaign results.",
    "panel.queue_missing":"Job counts are unknown. Missing or unverified data is never shown as zero.", "panel.logout_pending":"Sign-out confirmation pending",
    "language.tr":"Türkçe", "language.en":"English",
    "nav.overview":"Overview", "nav.strategy":"Strategy", "nav.agents":"Agents and activity",
    "nav.competitors":"Competitor insights", "nav.creative":"Creative studio",
    "nav.connections":"Connections", "nav.budget":"Costs and budgets", "nav.reports":"Reports",
    "nav.audit":"Audit and exceptions",
    "auth.sign_in":"Sign in", "auth.sign_out":"Sign out", "auth.session_expired":"Your session has expired. Sign in again.",
    "auth.mfa_required":"Multi-factor authentication is required.", "auth.denied":"You do not have access to this resource.",
    "auth.account":"Account", "auth.identity_unavailable":"Account verification is unavailable.",
    "action.refresh":"Refresh", "action.retry":"Try again", "action.reconnect":"Reconnect",
    "action.details":"View details", "action.download":"Download", "action.close":"Close",
    "action.pause":"Pause operations", "action.resume":"Resume operations",
    "action.approve":"Approve request", "action.reject":"Reject request",
    "action.confirm_pause":"Pause new operations? In-flight actions will be reconciled separately.",
    "state.loading":"Loading", "state.ready":"Ready", "state.unavailable":"Unavailable",
    "state.unknown":"Unknown", "state.unverified":"Unverified", "state.blocked":"Blocked",
    "state.stale":"Stale", "state.reconnect":"Reconnect required", "state.empty":"No records available",
    "state.error":"Could not load the requested information.", "state.pending":"Pending",
    "state.no_permission":"No permission", "state.offline":"Connection unavailable",
    "state.working":"Processing", "state.not_ready":"Service not ready",
    "api.AUTH_REQUIRED":"Sign in required", "api.DENIED":"Access denied",
    "api.NOT_FOUND":"Requested data not found", "api.STALE":"Data is stale",
    "api.UNVERIFIED":"Response could not be verified", "api.INVALID_REQUEST":"Invalid request",
    "api.UNKNOWN_EXTERNAL":"Job outcome unknown. Do not submit again with a new key.",
    "api.EXISTING_REQUEST":"Request already exists. Check its status.",
    "api.QUEUED":"Draft job queued", "api.AVAILABLE":"Snapshot available",
    "api.UNAVAILABLE":"Service unavailable", "api.READY":"Service ready", "api.HEALTHY":"Service responding",
    "api.SOURCE_UNAVAILABLE":"Source is unverified or data is stale",
    "data.actual":"Measured", "data.simulated":"Simulated", "data.unknown":"Unknown",
    "data.source":"Source", "data.period":"Reporting period", "data.as_of":"Last updated",
    "data.metric":"Metric", "data.currency":"Currency", "data.no_value":"Not available",
    "strategy.current":"Current strategy", "strategy.priorities":"Next priorities",
    "strategy.blockers":"Blockers", "strategy.evidence":"Evidence", "strategy.hypothesis":"Hypothesis",
    "strategy.revisions":"Strategy revisions", "strategy.next":"Next decision",
    "agents.name":"Agent name", "agents.id":"Agent ID", "agents.role":"Role",
    "agents.current_job":"Current job", "agents.next_job":"Next job", "agents.last_activity":"Last activity",
    "agents.health":"Agent health", "agents.attempts":"Attempts",
    "job.PLANNED":"Planned", "job.READY":"Ready", "job.LEASED":"Assigned",
    "job.RUNNING":"Running", "job.REVIEW_PENDING":"Review pending", "job.ACCEPTED":"Accepted",
    "job.ACTION_PENDING":"Action pending", "job.COMPLETED":"Completed", "job.BLOCKED":"Blocked",
    "job.RETRY_WAIT":"Waiting to retry", "job.FAILED":"Failed", "job.CANCELLED":"Cancelled",
    "job.UNKNOWN_EXTERNAL":"External outcome unknown",
    "creative.draft":"Draft", "creative.accepted":"Accepted", "creative.rejected":"Rejected",
    "creative.rights":"Usage rights", "creative.version":"Version", "creative.language":"Language",
    "budget.operating":"Operating costs", "budget.ad_spend":"Advertising spend",
    "budget.cap":"Approved limit", "budget.held":"Reserved", "budget.settled":"Settled",
    "budget.available":"Available", "budget.unknown_charge":"Unconfirmed charge",
    "budget.actual_cost":"Actual cost", "budget.estimate":"Estimated cost",
    "budget.report_title":"Budget ledger report", "budget.report_scope":"Choose a category, month and currency to request an authorized report.",
    "budget.select_kind":"Budget category", "budget.select_period":"Reporting month", "budget.select_currency":"Currency",
    "budget.choose":"Select", "budget.read":"View report", "budget.report_verified":"Verified ledger response",
    "budget.report_unavailable":"Ledger report unavailable", "budget.report_not_provider":"Settled ledger amounts are not independently verified provider costs or campaign results.",
    "budget.report_unknown":"Missing or denied amounts are unknown, not zero.", "budget.unknown_held":"Unconfirmed reserved amount",
    "budget.unknown_count":"Unconfirmed reservations", "budget.settled_ledger":"Settled in ledger",
    "budget.unknown_explanation":"Unconfirmed amounts are included in reserved funds; do not add them again.",
    "audit.event":"Event", "audit.time":"Time", "audit.reason":"Reason",
    "audit.incident":"Incident", "audit.exceptions":"Exceptions",
    "report.export":"Export report", "report.window":"Reporting window",
    "report.not_verified":"No verified report available", "report.confidence":"Confidence",
  },
  tr: {
    "strategy.title":"Strateji taslağı isteği",
    "strategy.scope":"SMARTon strateji kuyruğuna kabul isteyin. Tarayıcıda taslak üretilmez veya yayınlanmaz.",
    "strategy.request":"Strateji taslağı iste",
    "strategy.no_retry":"Bu sekmede doğrulanmış oturum başına bir istek. Otomatik tekrar yok; sonuç belirsizse yeni oturumdan önce kuyruk durumunu kontrol edin.",
    "strategy.not_draft":"Kuyruğa alınmış olması sadece işlem için kabul edildiği anlamına gelir; taslak üretildiği, yayınlandığı veya harcama yapıldığı anlamına gelmez.",
    "strategy.state.IDLE":"İsteğe hazır",
    "strategy.state.PENDING":"İstek gönderiliyor",
    "strategy.state.QUEUED":"Yalnızca kuyruğa alındı",
    "strategy.state.DUPLICATE":"Mevcut istek; tekrar göndermeyin",
    "strategy.state.UNKNOWN":"İstek sonucu belirsiz; tekrar göndermeyin",
    "strategy.state.DENIED":"İstek reddedildi",
    "strategy.state.UNAVAILABLE":"İstek kullanılamıyor",

    "ga4.title":"GA4 oturumları",
    "ga4.scope":"En son onaylanmış ve kaydedilmiş gözlem. Yeni sağlayıcı isteği yapılmaz.",
    "ga4.read":"Gözlemi görüntüle",
    "ga4.unavailable":"Doğrulanmış gözlem kullanılamıyor",
    "ga4.observed":"Gözlemlenen, kesinleşmemiş",
    "ga4.sessions":"Oturumlar",
    "ga4.day":"Rapor tarihi (mülkün yerel tarihi)",
    "ga4.asof":"Gözlem zamanı (UTC)",
    "ga4.disclaimer":"Eksik veya erişimi reddedilen veri kullanılamaz; sıfır değildir. Kaydedilen oturumlar kesin rapor veya canlı etkinlik değildir.",

    "nav.profiles":"Pazarlama profilleri",
    "profile.title":"Onaylı pazarlama profilleri",
    "profile.scope":"Profil kategorisini ve isteğe bağlı sürümü seçin.",
    "profile.kind":"Profil kategorisi",
    "profile.version_optional":"Sürüm (en güncel için boş bırakın)",
    "profile.read":"Profili görüntüle",
    "profile.verified":"Doğrulanmış profil yanıtı",
    "profile.unavailable":"Profil kullanılamıyor veya seçilmedi",
    "profile.read_only":"Salt okunur pazarlama bilgileri. Kampanya veya harcama başlatılmaz.",
    "profile.version":"Sürüm",
    "profile.source":"Kaynak referansı",
    "profile.kind.product":"Ürün",
    "profile.kind.brand":"Marka",
    "profile.kind.market":"Pazar",
    "profile.kind.price":"Fiyat",
    "profile.kind.goal":"Hedef",
    "profile.field.title":"Başlık",
    "profile.field.description":"Açıklama",
    "profile.field.price_cents":"Fiyat (alt birim)",
    "profile.field.currency":"Para birimi",
    "profile.field.age_min":"En düşük yaş",
    "profile.field.age_max":"En yüksek yaş",
    "profile.field.name":"Ad",
    "profile.field.slogan":"Slogan",
    "profile.field.logo_ref":"Logo referansı",
    "profile.field.primary_color":"Ana renk",
    "profile.field.region":"Bölge",
    "profile.field.language":"Dil",
    "profile.field.segment":"Segment",
    "profile.field.size":"Pazar büyüklüğü",
    "profile.field.denominator":"Fiyat birimi",
    "profile.field.interval":"Dönem",
    "profile.field.registrations":"Kayıtlar",
    "profile.field.completions":"Tamamlananlar",
    "profile.field.subscribers":"Aboneler",
    "profile.field.retention":"Elde tutma (%)",

    "app.name":"SMARTon", "app.customer":"Müşteri paneli", "language.label":"Dil",
    "panel.skip":"İçeriğe geç", "panel.navigation":"Müşteri menüsü", "panel.service":"Servis",
    "panel.readiness":"Operasyon durumu", "panel.connected_account":"Doğrulanmış hesap", "panel.connection_notice":"Yalnızca doğrulanmış veriler ve yetkiler gösterilir.",
    "panel.section_unavailable":"Bu bölüm doğrulanmış bir servise bağlı değil.",
    "panel.section_unavailable_hint":"Eksik verilerden ölçüm, aktif ajan veya kampanya sonucu üretilmez.",
    "panel.account_details":"Hesap bilgileri", "panel.account_name":"Adı", "panel.account_id":"Hesap kimliği",
    "panel.snapshot_details":"Kanıt kaydı", "panel.snapshot_name":"Kayıt", "panel.snapshot_version":"Sürüm",
    "panel.snapshot_unknown":"Kaynak ve raporlama dönemi doğrulanmadığı için rapor değeri gösterilmiyor.",
    "panel.service_notice":"Panel kampanya başlatmaz ve harcama yapmaz. Günlük stratejiyi SMARTon yönetir.",
    "panel.unconnected":"Hesap bağlı değil", "panel.verified_session":"Doğrulanmış oturum",
    "vault.title":"Müşteri API anahtarı ayarları", "vault.delivery":"Yetkili teslimat modu",
    "vault.unavailable":"Teslimat ayarları kullanılamıyor", "vault.access_hint":"Teslimat anahtarını yalnızca yetkili müşteri yöneticisi yönetebilir.",
    "vault.configured":"Yapılandırılmış", "vault.not_configured":"Yapılandırılmamış", "vault.key_status":"API anahtarı durumu",
    "vault.current_cap":"Geçerli aylık USD sınırı", "vault.no_cap":"Onaylı sınır yok; ücretli işlem kapalı",
    "vault.key":"Yeni müşteri API anahtarı", "vault.cap_input":"Aylık sınır (USD)", "vault.cap_suggested":"Öneri: sunucu ve model için toplam aylık 100 USD. Model payını sunucu uygular; doğrulanana kadar etkin değildir.",
    "vault.key_hint":"Müşteriye ait anahtarı girin. Anahtar tekrar gösterilmez.",
    "vault.rotate":"Anahtarı kaydet / değiştir", "vault.update_cap":"Sınırı güncelle", "vault.revoke":"Anahtarı iptal et", "vault.confirm_revoke":"Anahtar iptalini onayla",
    "vault.working":"Gönderiliyor", "vault.success":"Değişiklik onaylandı; ayarlar doğrulandı.",
    "vault.invalid":"Geçerli anahtar ve pozitif USD sınırı girin.", "vault.uncertain":"Değişiklik veya yetki doğrulanamadı. Ayarları yenileyin; körlemesine tekrar göndermeyin.",
    "vault.refresh":"Ayarları yenile", "vault.no_fallback":"Alternatif anahtar veya geliştirici bağlantısı kullanılmaz.",
    "panel.queue_title":"İş kuyruğu durumu", "panel.queue_scope":"Yalnızca yetkili hesabınıza ait güncel iş sayıları.",
    "panel.queue_verified":"Doğrulanmış yanıt", "panel.queue_unknown":"Kuyruk durumu bilinmiyor",
    "panel.queue_not_agents":"İş sayıları, aktif ajan sayısı, model işlem hızı veya kampanya sonucu değildir.",
    "panel.queue_missing":"İş sayıları bilinmiyor. Eksik veya doğrulanmamış veri sıfır gösterilmez.", "panel.logout_pending":"Çıkış doğrulaması bekleniyor",
    "language.tr":"Türkçe", "language.en":"English",
    "nav.overview":"Genel bakış", "nav.strategy":"Strateji", "nav.agents":"Ajanlar ve faaliyetler",
    "nav.competitors":"Rakip analizi", "nav.creative":"İçerik stüdyosu",
    "nav.connections":"Bağlantılar", "nav.budget":"Maliyetler ve bütçeler", "nav.reports":"Raporlar",
    "nav.audit":"Denetim ve istisnalar",
    "auth.sign_in":"Giriş yap", "auth.sign_out":"Çıkış yap", "auth.session_expired":"Oturumunuz sona erdi. Yeniden giriş yapın.",
    "auth.mfa_required":"Çok faktörlü kimlik doğrulama gerekiyor.", "auth.denied":"Bu kaynağa erişim yetkiniz yok.",
    "auth.account":"Hesap", "auth.identity_unavailable":"Hesap doğrulama şu anda kullanılamıyor.",
    "action.refresh":"Yenile", "action.retry":"Tekrar dene", "action.reconnect":"Yeniden bağlan",
    "action.details":"Ayrıntıları gör", "action.download":"İndir", "action.close":"Kapat",
    "action.pause":"İşlemleri duraklat", "action.resume":"İşlemleri sürdür",
    "action.approve":"Talebi onayla", "action.reject":"Talebi reddet",
    "action.confirm_pause":"Yeni işlemler duraklatılsın mı? Devam eden işlemlerin sonucu ayrıca doğrulanacak.",
    "state.loading":"Yükleniyor", "state.ready":"Hazır", "state.unavailable":"Kullanılamıyor",
    "state.unknown":"Bilinmiyor", "state.unverified":"Doğrulanmadı", "state.blocked":"Engellendi",
    "state.stale":"Güncel değil", "state.reconnect":"Yeniden bağlantı gerekli", "state.empty":"Görüntülenecek kayıt yok",
    "state.error":"İstenen bilgiler yüklenemedi.", "state.pending":"Bekliyor",
    "state.no_permission":"Yetki yok", "state.offline":"Bağlantı yok",
    "state.working":"İşleniyor", "state.not_ready":"Servis hazır değil",
    "api.AUTH_REQUIRED":"Giriş yapmanız gerekiyor", "api.DENIED":"Erişim reddedildi",
    "api.NOT_FOUND":"İstenen veri bulunamadı", "api.STALE":"Veri güncel değil",
    "api.UNVERIFIED":"Yanıt doğrulanamadı", "api.INVALID_REQUEST":"Geçersiz istek",
    "api.UNKNOWN_EXTERNAL":"İşin sonucu bilinmiyor. Yeni anahtarla yeniden göndermeyin.",
    "api.EXISTING_REQUEST":"İstek zaten mevcut. Durumunu kontrol edin.",
    "api.QUEUED":"Taslak işi kuyruğa alındı", "api.AVAILABLE":"Veri anlık görüntüsü mevcut",
    "api.UNAVAILABLE":"Servis kullanılamıyor", "api.READY":"Servis hazır", "api.HEALTHY":"Servis yanıt veriyor",
    "api.SOURCE_UNAVAILABLE":"Kaynak doğrulanmadı veya veri güncel değil",
    "data.actual":"Ölçülmüş", "data.simulated":"Simülasyon", "data.unknown":"Bilinmiyor",
    "data.source":"Kaynak", "data.period":"Raporlama dönemi", "data.as_of":"Son güncelleme",
    "data.metric":"Ölçüm", "data.currency":"Para birimi", "data.no_value":"Veri yok",
    "strategy.current":"Güncel strateji", "strategy.priorities":"Sonraki öncelikler",
    "strategy.blockers":"Engeller", "strategy.evidence":"Kanıt", "strategy.hypothesis":"Hipotez",
    "strategy.revisions":"Strateji güncellemeleri", "strategy.next":"Sonraki karar",
    "agents.name":"Ajan adı", "agents.id":"Ajan kimliği", "agents.role":"Görev",
    "agents.current_job":"Aktif iş", "agents.next_job":"Sıradaki iş", "agents.last_activity":"Son faaliyet",
    "agents.health":"Ajan durumu", "agents.attempts":"Deneme sayısı",
    "job.PLANNED":"Planlandı", "job.READY":"Hazır", "job.LEASED":"Atandı",
    "job.RUNNING":"Çalışıyor", "job.REVIEW_PENDING":"Denetim bekliyor", "job.ACCEPTED":"Kabul edildi",
    "job.ACTION_PENDING":"İşlem bekliyor", "job.COMPLETED":"Tamamlandı", "job.BLOCKED":"Engellendi",
    "job.RETRY_WAIT":"Yeniden deneme bekliyor", "job.FAILED":"Başarısız", "job.CANCELLED":"İptal edildi",
    "job.UNKNOWN_EXTERNAL":"Dış işlem sonucu bilinmiyor",
    "creative.draft":"Taslak", "creative.accepted":"Kabul edildi", "creative.rejected":"Reddedildi",
    "creative.rights":"Kullanım hakları", "creative.version":"Sürüm", "creative.language":"Dil",
    "budget.operating":"İşletim maliyetleri", "budget.ad_spend":"Reklam harcaması",
    "budget.cap":"Onaylı sınır", "budget.held":"Ayrılan tutar", "budget.settled":"Kesinleşen tutar",
    "budget.available":"Kullanılabilir", "budget.unknown_charge":"Doğrulanmamış ücret",
    "budget.actual_cost":"Gerçek maliyet", "budget.estimate":"Tahmini maliyet",
    "budget.report_title":"Bütçe defteri raporu", "budget.report_scope":"Yetkili raporu istemek için kategori, ay ve para birimi seçin.",
    "budget.select_kind":"Bütçe kategorisi", "budget.select_period":"Raporlama ayı", "budget.select_currency":"Para birimi",
    "budget.choose":"Seçin", "budget.read":"Raporu görüntüle", "budget.report_verified":"Doğrulanmış defter yanıtı",
    "budget.report_unavailable":"Defter raporu kullanılamıyor", "budget.report_not_provider":"Defterde kesinleşen tutarlar bağımsız doğrulanmış sağlayıcı maliyeti veya kampanya sonucu değildir.",
    "budget.report_unknown":"Eksik veya erişimi reddedilen tutarlar bilinmiyor, sıfır değildir.", "budget.unknown_held":"Doğrulanmamış ayrılmış tutar",
    "budget.unknown_count":"Doğrulanmamış rezervasyonlar", "budget.settled_ledger":"Defterde kesinleşen",
    "budget.unknown_explanation":"Doğrulanmamış tutarlar ayrılan fonlara dahildir; tekrar eklenmez.",
    "audit.event":"Olay", "audit.time":"Zaman", "audit.reason":"Sebep",
    "audit.incident":"Hadise", "audit.exceptions":"İstisnalar",
    "report.export":"Raporu dışa aktar", "report.window":"Raporlama aralığı",
    "report.not_verified":"Doğrulanmış rapor yok", "report.confidence":"Güven düzeyi",
  }
};
export const locales=Object.freeze(["tr","en"]);
for(const locale of locales) Object.freeze(copy[locale]);
Object.freeze(copy);
const formats={tr:"tr-TR",en:"en-GB"};
export const keys=Object.freeze(Object.keys(copy.en).sort());
if (JSON.stringify(keys)!==JSON.stringify(Object.keys(copy.tr).sort())) throw new Error("incomplete translation catalog");
const currencies=new Set(typeof Intl.supportedValuesOf==="function"?Intl.supportedValuesOf("currency"):["USD","EUR","TRY","GBP","AED"]);
function localeFormat(locale) {
  if(!locales.includes(locale)) throw new TypeError("unknown locale");
  return formats[locale];
}
export function chooseLocale(raw) {
  return typeof raw==="string" && /^tr(?:[-_]|$)/i.test(raw) ? "tr" : "en";
}
export function text(locale,key) {
  if(!locales.includes(locale)||typeof key!=="string"||!Object.hasOwn(copy[locale],key)) throw new TypeError("unknown locale key");
  return copy[locale][key];
}
export function jobLabel(locale, state) {
  const key=typeof state==="string"?"job."+state:"";
  return Object.hasOwn(copy.en,key)?text(locale,key):text(locale,"state.unknown");
}
const missingProvenance=new Set(["unknown","unavailable","unverified","missing","n/a","null","none","bilinmiyor","doğrulanmadı","veri yok"]);
export function apiLabel(locale,state) {
  const key=typeof state==="string"?"api."+state:"";
  return Object.hasOwn(copy.en,key)?text(locale,key):text(locale,"state.unknown");
}
function validPeriod(period) {
  return typeof period==="string" && period.trim().length>0 && !missingProvenance.has(period.trim().toLocaleLowerCase());
}
export function metric(locale,record) {
  const unknown=()=>({value:text(locale,"data.no_value"),label:text(locale,"data.unknown")});
  if(!record||!["actual","simulated"].includes(record.kind)||typeof record.value!=="number"||
      !Number.isFinite(record.value)||!validPeriod(record.period)||!validPeriod(record.source)) return unknown();
  const options=record.value!==0&&Math.abs(record.value)<0.000001?{notation:"scientific",maximumSignificantDigits:6}:{maximumFractionDigits:6};
  return {value:new Intl.NumberFormat(localeFormat(locale),options).format(record.value),
          label:text(locale,"data."+record.kind)};
}
export function money(locale,record) {
  const unknown=()=>({value:text(locale,"data.no_value"),label:text(locale,"data.unknown")});
  if(!record||!["actual","simulated"].includes(record.kind)||!validPeriod(record.period)||
      !validPeriod(record.source)||!Number.isSafeInteger(record.minor)||Math.abs(record.minor)>9e12||
      typeof record.currency!=="string"||!currencies.has(record.currency)||
      !Number.isInteger(record.scale)||record.scale<0||record.scale>3) return unknown();
  return {value:new Intl.NumberFormat(localeFormat(locale),{style:"currency",currency:record.currency,
      minimumFractionDigits:record.scale,maximumFractionDigits:record.scale}).format(record.minor/(10**record.scale)),
      label:text(locale,"data."+record.kind)};
}
export function timestamp(locale,iso, timeZone="UTC") {
  const parsed=typeof iso==="string"?/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.exec(iso):null;
  if(!parsed) return text(locale,"data.no_value");
  const [year,month,day,hour,minute,second]=parsed.slice(1).map(Number);
  if(year<1900||month<1||month>12||day<1||day>new Date(Date.UTC(year,month,0)).getUTCDate()||
      hour>23||minute>59||second>59) return text(locale,"data.no_value");
  const d=new Date(iso);
  if(!Number.isFinite(d.getTime())) return text(locale,"data.no_value");
  try{return new Intl.DateTimeFormat(localeFormat(locale),{dateStyle:"medium",timeStyle:"short",timeZone}).format(d);}
  catch{return text(locale,"data.no_value");}
}

// Ledger minor units are exact integers. Never round via division into a JS float.
export function budgetMinor(locale,minor,currency){
  if(!Number.isSafeInteger(minor)||minor<0||!["USD","EUR","TRY","GBP","AED"].includes(currency))return text(locale,"data.no_value");
  const units=BigInt(minor),fmt=new Intl.NumberFormat(localeFormat(locale),{style:"currency",currency,currencyDisplay:"code",minimumFractionDigits:2,maximumFractionDigits:2});
  return fmt.formatToParts(units/100n).map(part=>part.type==="fraction"?String(units%100n).padStart(2,"0"):part.value).join("");
}

