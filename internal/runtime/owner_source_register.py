"""Private operator-configured, non-sensitive source evidence register.
No provider calls. Typed private intake facts only; no arbitrary strings or credentials.
"""
import json,re
from datetime import datetime,timezone
from types import MappingProxyType

SOURCES=MappingProxyType({
 'marketing_brief':('Pazarlama şartnamesi / Ürün','Marketing brief / Product'),
 'creative_assets':('Marka / Tanıtım varlıkları','Brand / Promotional assets'),
 'pricing':('Fiyatlandırma kanıtı','Pricing evidence'),
 'firebase':('Firebase','Firebase'),'ga4':('Google Analytics 4','Google Analytics 4'),
 'google_play_console':('Google Play Console','Google Play Console'),'apple_developer':('Apple Developer','Apple Developer'),
 'apple_ads':('Apple Ads','Apple Ads'),'google_ads':('Google Ads','Google Ads'),'openai':('OpenAI','OpenAI'),'higgsfield':('Higgsfield','Higgsfield'),
 'deepseek':('DeepSeek','DeepSeek'),'nvidia':('NVIDIA','NVIDIA'),
})
# Controlled facts keyed to actual evidence labels only; no data values can enter.
FACTS=MappingProxyType({
 'marketing_brief':{
 'ages_4_12_logic_play':('4–12 yaş: gelişimsel mantık ve oyun; resmi ders/takviye eğitimi değil.','Ages 4–12: developmental logic and play; not formal tutoring.'),
 'preview_then_subscription':('Kurslarda başlangıçta ücretsiz görevler, ardından abonelik; sabit ücretsiz görev sayısı belirtilmedi.','Courses start with free tasks, then subscription; a fixed number of free tasks was not specified.'),
 'progress_streaks':('İlerleme ve seri (streak) takibi.','Progress and streak tracking.'),
 'separate_coins_freezes':('Ayrı jetonlar ve seri dondurma özelliği.','Separate coins and streak freezes.'),
 'album_no_rarity':('Albüm kartları; nadirlik sınıflandırması yok.','Album cards; no rarity classification.'),
 'narration_refresh':('Seslendirme ve içerik yenileme.','Narration and content refresh.'),
 'campaign_languages':('Kampanya dilleri EN/RU/UK/TR/AR; müşteri paneli TR/EN.','Campaign languages EN/RU/UK/TR/AR; customer panel TR/EN.'),
 'aggregate_kpi_scope':('Ebeveyn kaydı, ücretsiz önizleme, ücretli dönüşüm, elde tutma, LTV ve ROI: yalnız toplulaştırılmış kanıtla ölçülür.','Parent registration, free preview, paid conversion, retention, LTV and ROI: measured only with aggregate evidence.'),
 'buyer_parents_only':('Hedef alıcı yalnızca ebeveynler ve yasal vasiler.','Target buyers are parents and legal guardians only.'),
 'diaspora_uk_ru':('Ukraynaca ve Rusça konuşan diaspora hedef kitle olarak bildirildi.','Ukrainian- and Russian-speaking diaspora was reported as a target audience.'),
 'objective_three_months':('3 aylık hedef: aktif ücretli aboneler, yeni ebeveynler ve ücretsiz görevden ücretliye dönüşüm.','Three-month objectives: active paid subscribers, new parents, and free-task to paid conversion.'),
 'objective_six_twelve_months':('6–12 aylık hedef: tekrar eden büyüme, elde tutma, yenilemeler, LTV, uluslararası pazarlar ve pozitif ROI.','Six-to-twelve-month objectives: recurring growth, retention, renewals, LTV, international markets, and positive ROI.'),
 'organic_instagram_creator_collabs':('Müşteri alımında aktif organik Instagram ve içerik üreticisi işbirlikleri bildirildi.','Active organic Instagram and creator collaborations were reported in customer intake.'),
 'prior_apple_ads':('Müşteri alımında Apple Ads yeni başlatılmış olarak bildirildi; mevcut harcama veya bağlantı ölçülmedi.','Apple Ads was reported as recently launched in intake; no current spend or integration was measured.'),
 'zero_spend_marketing_only':('Reklam harcaması sıfır; sadece pazarlama; çocuklara ait kişisel veri yok.','Zero ad spend; marketing only; no child personal data.'),
 },
 'creative_assets':{
 'official_logo_mascot':('Resmi logo ve maskot alındı.','Official logo and mascot received.'),
 'two_banners_original_promo':('İki banner ve orijinal tanıtım alındı.','Two banners and original promotional asset received.'),
 'original_asset_colors':('Marka görsellerinde orijinal varlık renkleri korunur; tahmini renk kodları kullanılmaz.','Preserve the original brand asset colors; do not invent color codes.'),
 'slogan_play_enjoy_learn':('Slogan: PLAY, ENJOY & LEARN.','Slogan: PLAY, ENJOY & LEARN.'),
 },
 'pricing':{'approved_current_intake_variants_unverified':('Onaylı fiyat bilgisi müşteri alımında mevcut; yerel mağaza varyantları veya canlı fiyat doğrulanmadı.','Approved pricing exists in customer intake; local store variants or live pricing have not been verified.'),'no_promotions_supplied':('Müşteri alımında promosyon fiyatı paylaşılmadı.','No promotional price was supplied in customer intake.'),'web_mobile_plans':('Web ve mobil abonelik planları alımda bildirildi.','Web and mobile subscription plans were provided in intake.')},
 'firebase':{'interactive_viewer':('Firebase Viewer etkileşimli erişimi. Bu, GA4 API bağlantısını kanıtlamaz.','Firebase interactive Viewer access. This does not establish GA4 API connectivity.'),'ga4_link_seen_no_apps':('Firebase ile Google Analytics bağlantısı ekranda açık görünüyor; kayıtlı uygulama görünmüyor.','The Firebase to Google Analytics link is shown as enabled; no registered app is shown.'),'no_google_ads_link':('Bağlı bir Google Ads hesabı görünmüyor.','No linked Google Ads account is shown.')},
 'ga4':{'api_not_verified':('Gerçek GA4 API bağlantısı doğrulanmadı.','Real GA4 API connectivity not verified.'),'interactive_viewer_no_stream_seen':('GA4 ekranına görüntüleyici erişimi doğrulandı; veri akışı görünmüyor. Bu, sıfır veri demek değildir.','Interactive GA4 Viewer access verified; no data stream is shown. This does not mean zero data.')},
 'google_play_console':{'invite_valid_terms_pending':('Davet geçerli; şartların kabulü bekleniyor.','Invitation valid; terms acceptance pending.'),'interactive_access_no_api_grant':('Play Console ekranına giriş ve bir Android uygulaması doğrulandı; program erişimi için yetki yok.','Play Console sign-in and one Android app verified; no permission for programmatic access.')},
 'apple_developer':{'invite_expired':('Apple Developer davetinin süresi dolmuş.','Apple Developer invitation expired.'),'invite_renewed_sign_in_needed':('Yeni App Store Connect daveti geçerli; Apple hesabıyla giriş bekleniyor. Bağlı değil.','The new App Store Connect invitation is valid; Apple account sign-in is pending. Not connected.')},
 'apple_ads':{'sign_in_rejected':('Apple Ads oturum açma reddedildi.','Apple Ads sign-in rejected.'),'invite_opened_password_needed':('Apple Ads daveti açıldı; hesap parolasıyla giriş bekleniyor. Bağlı değil.','Apple Ads invitation opened; sign-in with the account password is pending. Not connected.')},
 'google_ads':{'no_accessible_account':('Erişilebilen bir Google Ads hesabı yok. Bağlı değil.','No accessible Google Ads account. Not connected.')},
 'openai':{'api_requested':('OpenAI API erişimi istendi; gerçek bağlantı doğrulanmadı.','OpenAI API access requested; real connectivity not verified.')},
 'higgsfield':{'api_requested':('Higgsfield API erişimi istendi; gerçek bağlantı doğrulanmadı.','Higgsfield API access requested; real connectivity not verified.')},
 'deepseek':{'pc_key_authorized_pending_smoke':('PC API anahtarı yetkilendirildi; gerçek bağlantı testi bekleniyor.','PC API key authorized; real connectivity smoke test pending.')},
 'nvidia':{'pc_key_authorized_pending_smoke':('PC API anahtarı yetkilendirildi; gerçek bağlantı testi bekleniyor.','PC API key authorized; real connectivity smoke test pending.')},
})
# 'verified' needs the one fact that says who saw it; it is never a connection.
OPENED={'firebase':'interactive_viewer','ga4':'interactive_viewer_no_stream_seen','google_play_console':'interactive_access_no_api_grant'}
WAITING=frozenset(('invite_renewed_sign_in_needed','invite_opened_password_needed'))
INFO=frozenset(('received','requested','pending','not_received','not_applicable'))
INTERACTIVE=frozenset(('verified','pending','invite_expired','sign_in_rejected','not_verified','not_applicable'))
API=frozenset(('requested','pending_smoke','not_verified','not_applicable'))
EVIDENCE=frozenset(('source_verified','reported','not_verified'))
KEYS=frozenset(('source','information','interactive','api','evidence','as_of','facts'))
OPTIONAL={'pricing':frozenset(('plans',)),'marketing_brief':frozenset(('markets','links'))}
COUNTRY_CODES=frozenset(('UA','KZ','TR','AE','US','GB','CA'))
APPROVED_LINKS=MappingProxyType({'website':('Resmi web sitesi','Official website','https://smarton.biz/en/'),'app_store_redirect':('Resmi uygulama bağlantısı','Official app link','https://onelink.to/8x8rp3')})

DATE=re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',re.ASCII)

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError('duplicate register field')
        out[k]=v
    return out

def validate_timestamp(value):
    if type(value) is not str or not DATE.fullmatch(value):return False
    try:return datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)<=datetime.now(timezone.utc)
    except ValueError:return False

def parse_register(raw):
    if raw is None:return ()
    if type(raw) is not str or not 1<=len(raw.encode('utf-8'))<=16384:raise ValueError('source register configuration')
    try:data=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('constant')))
    except (ValueError,TypeError,RecursionError):raise ValueError('source register configuration') from None
    if type(data) is not dict or set(data)!={'version','rows'} or type(data['version']) is not int or data['version']!=1 or type(data['rows']) is not list or len(data['rows'])>len(SOURCES):raise ValueError('source register schema')
    seen=set();out=[]
    for r in data['rows']:
        if type(r) is not dict or not KEYS<=set(r) or any(type(r[k]) is not str for k in KEYS-{'facts'}) or r['source'] not in SOURCES or r['source'] in seen or r['information'] not in INFO or r['interactive'] not in INTERACTIVE or r['api'] not in API or r['evidence'] not in EVIDENCE or not validate_timestamp(r['as_of']):raise ValueError('source register row')
        if not set(r)<=KEYS|OPTIONAL.get(r['source'],frozenset()):raise ValueError('source register unexpected field')
        plans=();markets=();links=()
        if 'plans' in r:
            p=r['plans']
            if type(p) is not list or len(p)!=3 or any(type(x) is not dict or set(x)!={'months','currency','amount_cents'} or type(x['months']) is not int or x['months'] not in (1,6,12) or x['currency']!='USD' or type(x['amount_cents']) is not int or not 1<=x['amount_cents']<=1000000 for x in p) or {x['months'] for x in p}!={1,6,12}:raise ValueError('source register plans')
            if r['information']!='received' or r['evidence']!='source_verified':raise ValueError('source register pricing evidence')
            plans=tuple(MappingProxyType(dict(x)) for x in sorted(p,key=lambda x:x['months']))
        if 'markets' in r:
            m=r['markets']
            if type(m) is not list or not 1<=len(m)<=len(COUNTRY_CODES) or any(type(x) is not str or x not in COUNTRY_CODES for x in m) or len(set(m))!=len(m):raise ValueError('source register markets')
            if r['information']!='received' or r['evidence']!='source_verified':raise ValueError('source register market evidence')
            markets=tuple(m)
        if 'links' in r:
            l=r['links']
            if type(l) is not list or not 1<=len(l)<=len(APPROVED_LINKS) or any(type(x) is not str or x not in APPROVED_LINKS for x in l) or len(set(l))!=len(l):raise ValueError('source register public link')
            if r['information']!='received' or r['evidence']!='source_verified':raise ValueError('source register link evidence')
            links=tuple(l)
        facts=r['facts'];allowed=FACTS[r['source']]
        if type(facts) is not list or len(facts)>len(allowed) or any(type(x) is not str or x not in allowed for x in facts) or len(set(facts))!=len(facts):raise ValueError('source register facts')
        if r['evidence']=='not_verified' and (facts or r['information']=='received' or r['interactive']=='verified' or r['api']=='verified'):raise ValueError('source register evidence')
        if r['interactive']=='verified' and (OPENED.get(r['source']) not in facts or r['evidence']!='source_verified' or r['information']!='received'):raise ValueError('source register access evidence')
        # Reject contradictions between controlled factual statement and label.
        for fact in facts:
            if fact in OPENED.values() and (r['interactive']!='verified' or r['api']!='not_verified'):raise ValueError('source register contradictory fact')
            if fact=='api_not_verified' and r['api']!='not_verified':raise ValueError('source register contradictory fact')
            if fact=='no_accessible_account' and (r['interactive']!='not_verified' or r['api']!='not_verified'):raise ValueError('source register contradictory fact')
            if (fact=='invite_valid_terms_pending' or fact in WAITING) and (r['interactive']!='pending' or r['api']!='not_verified'):raise ValueError('source register contradictory fact')
            if fact=='invite_expired' and (r['interactive']!='invite_expired' or r['api']!='not_verified'):raise ValueError('source register contradictory fact')
            if fact=='sign_in_rejected' and (r['interactive']!='sign_in_rejected' or r['api']!='not_verified'):raise ValueError('source register contradictory fact')
            if fact=='api_requested' and (r['api']!='requested' or r['interactive']!='not_verified'):raise ValueError('source register contradictory fact')
            if fact=='pc_key_authorized_pending_smoke' and (r['api']!='pending_smoke' or r['interactive']!='not_verified'):raise ValueError('source register contradictory fact')
        if r['source'] in ('marketing_brief','creative_assets','pricing') and (r['interactive']!='not_applicable' or r['api']!='not_applicable'):raise ValueError('source register scope')
        if r['source'] not in ('marketing_brief','creative_assets','pricing') and (r['interactive']=='not_applicable' and r['api']=='not_applicable'):raise ValueError('source register scope')
        seen.add(r['source']);out.append(MappingProxyType({**r,'facts':tuple(facts),'plans':plans,'markets':markets,'links':links}))
    return tuple(out)

def response_rows(register):
    return [{**r,'plans':[dict(x) for x in r['plans']],'markets':list(r['markets']),'links':[{'code':x,'tr':APPROVED_LINKS[x][0],'en':APPROVED_LINKS[x][1],'url':APPROVED_LINKS[x][2]} for x in r['links']],'label_tr':SOURCES[r['source']][0],'label_en':SOURCES[r['source']][1],'facts':[{'code':x,'tr':FACTS[r['source']][x][0],'en':FACTS[r['source']][x][1]} for x in r['facts']]} for r in register]
