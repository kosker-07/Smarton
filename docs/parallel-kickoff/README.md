# SMARTon · 12 işçiyle paralel başlangıç

**Hazırlık belgesi.** Hâlihazırda yayımlanmış ana iş planı, K00 ve erişim/yayın/harcama onayları değişmez. Bu dal runner açmaz, iş dispatch etmez veya canlıya geçmez. 12 geliştirme işçisi, 15 uzman + GM olan ürün ajanlarından ayrıdır. İlk sürüm GPT-only.

## İlk gün aynı anda

- [D01 Project manager / ChatGPT](D01.md): K00 kanıt şablonu, 47 kartın önkoşul/kanıt denetimi ve günlük durum tablosu.
- [D02 Deputy technical lead](D02.md): Arayüz sözleşmelerini, dosya sahipliğini ve inceleme listesini hazırla.
- [D03 Independent controller](D03.md): T01–T40 kanıt tablosu, negatif kontroller ve test veri üretim kuralları.
- [D04 Backend data/auth](D04.md): Sentetik tenant, kullanıcı ve rol örnekleri; ilk API ve şema sözleşme taslağı.
- [D05 Backend connectors](D05.md): Apple, Google, GA4, Meta için sahte yanıtlar; yetki yok/expired/erişim kesildi tabloları.
- [D06 Backend budget/evidence](D06.md): Ayrı işletim ve reklam bütçesi örnekleri, sıfır reklam bütçesi ve kuruş sınırı vakaları.
- [D07 Frontend design](D07.md): Onaylı İngilizce Liquid Glass demo, ekran akışı ve klavye/kontrast referansı.
- [D08 Frontend workflows](D08.md): Sahte API ile bağlantı, strateji, iş durumu ve hata halleri; D07 bileşenleriyle uyum.
- [D09 AI orchestration](D09.md): Kuyruk durumları, kiralama, tekrar ve GPT taklit yanıtı sözleşmesi.
- [D10 AI skills/connectors](D10.md): 39 taslağı kaynak/lisans/girdi/çıktı eşlemesine al; GM ve A01–A15 için sentetik fişler.
- [D11 DevOps/security](D11.md): Ayrı test grupları, geçici koşucu izolasyonu, yedek/geri dönüş planı.
- [D12 Test automation](D12.md): Test iskeleti, sahte veri, test kanıtı dosya adları ve tekrar koşma koşulları.

Bu 12 hazırlık hattı **K00 sonrasında aynı anda** yürür. Ürün kodunda ilk uygulama W01 ardından W02 ve W03; diğerleri taklit veri, sözleşme, test ve inceleme hazırlığına paralel başlar. W05 bağımsız kontrolü olmadan W04 birleşmez. 47 uygulama işinin hepsini aynı anda birleştirmek değil, her işin sahibini ilk gün belirlemek ve önkoşul açılır açılmaz bekletmeden yürütmek hedeflenir.

## Birleştirme ve kapanış

1. D01 her karta sahip, tam SHA, dal, dosya sahipliği, önkoşul, T01–T40 kanıtı ve durma koşulu ekler. Ortak sözleşmelerin yazan sahibi tek; diğerleri sabit örnek ve taklit veriyi kullanır. D02 aynı dosyaya iki yazan atamaz.
2. İlk CI turunda ortak VPS'te en fazla iki ağır iş aynı anda. SMARTon yuvaları güvenli yönlendirme doğrulanana kadar kapalı. Kapasite artışı kuyruk, RAM ve I/O ölçümüne göre; 12 işçi 12 runner değildir.
3. D03 ve D12 ayrı görevlerdir: D12 testleri kurar/koşar, D03 çıkan kanıtı bağımsız değerlendirir. D02 yalnız doğrulanmış yeşil tam SHA'yı birleştirir. Ana dal tekrar yeşil olmadan sıradaki birleşme yok.
4. G7, G14, G21 ve G28 kapıları aynen korunur. W44 düzeltme tamponu; W45 G28 ve W44 olmadan açılmaz. W46 canlı devir/yayın için ayrıca açık yetki ister. 28 gün teknik hedef, 40–45 gün koşullu ticari tahmin.
5. Bir iş; kabul kanıtı, sonuca ait SHA ve bağımsız karar olmadan kapanmaz. Erişim/izin eksikse sahip ve sıradaki adımla **BLOCKED** kalır; bu satır tamamlanmış sayılmaz.

[Tüm 47 kart ve önkoşulları](TASK_COVERAGE.md) · [Asıl iş planı](../P17_EXECUTION_PLAN.md)
