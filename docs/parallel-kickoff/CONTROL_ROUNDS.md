# SMARTon · Kontrol turları ve eskalasyon
Durum: hazırlık. K00 sonrasında etkinleştirilecek çalışma düzeni. Bu dosya takvim ya da otomasyon açmaz, sunucu işlemi yapmaz.

## Kontrol saatleri (Europe/Istanbul)

| Ne zaman | Kim | Kontrol | Çıktı |
|---|---|---|---|
| İlk tur, K00 onayı sonrası | D01+D02+D03 | Ödeme/erişim kanıtı, işçi erişimi, ayrı dallar, çalışır CI kapasitesi, dosya sahipleri | K00 kaydı; her profil için ilk bağımsız kart. |
| Her saatin :00 ve :30 dakikası | D01–D12, her işçi ayrı tur | 47 kartın sahip/bağımlılık durumu; açık PR, tam SHA, koşu kuyruğu ve son sonuç; inceleme bekleyenler | Yalnız değişen kartlar ve sonraki adım. Boş turda bildirim yok. |
| PR hazır olduğunda ve her birleşmeden hemen sonra | D02+D03 | Tam SHA, başarılı testler, bağımsız inceleme, atlanan zorunlu test olmaması; birleşme sonrası ana dal | PASS/BLOCKED ve kanıt. Ana dal yeşile dönmeden başka birleşme yok. |
| İş gününde 09:00 | D01 | Bugünkü bağımsız işler, kapasite ve öncelikli üç engel | Sıralı iş kartları. |
| İş gününde 18:00 | D01 | Biten işler, henüz doğrulanmayanlar, sonraki günün ilk işleri | Tek kısa günlük özet; kanıt linkleri. |
| 7 / 14 / 21 / 28. iş planı günleri | D03, D02, D01 | Sırasıyla altyapı, kontrollü pilot, bütçe/kanıt, entegre kabul | Geçmezse sonraki kapı açılmaz; W44 düzeltme tamponu. |

**Her işçi 30 dakikada bir kendi turunu çalıştırır.** D01–D12'nin her biri önce kendi LOCK/iş/PR ve CI durumunu, sonra hazır önkoşulu veya blokajı kontrol eder. Devam eden işi yeniden başlatmaz; aynı dal için ikinci yazan açmaz. İş yoksa veya değişiklik yoksa sessiz kalır. D01 tur sonuçlarını birleştirir, kullanıcıya 12 ayrı rapor gönderilmez. Bu sıklık 12 ağır CI işi açma izni değildir.

09:00 ve 18:00 raporlama saatleridir, birleştirme veya işlem onayı değildir. Gece işlem yoksa rutin bildirim yok. İlk pilot dönemi ölçüldüğünde (G7) kapasite ve tur düzeni gözden geçirilir.

## Hazır iş ve bağımsız denetim
- D01, **D01–D12’nin her biri için en az bir önkoşulu tamamlanmış yedek kart** tutar. Aktif iş ve hazır yedek ayrı yazılır; bekleyen bağımlılık hazır sayılmaz. Kart kapanınca aynı turda yedek yenilenir. D02/D03 için yedek iş inceleme veya denetim olabilir; denetmen ürün kartının yazarı yapılmaz.
- Aktif kart durursa işçi nedeni ve kanıtı kaydeder, hazır yedeğe geçer. Önkoşulu açık, onaylı yedek yoksa D01 aynı turda güvenli bağımsız test, inceleme veya belge işini atar. Yapay iş, kapsam genişletme, izin atlama ve ikinci ağır iş açma yok.
- Her teslimatta kart yazarı dışında bir denetmen ve bağımsız PASS/FAIL/BLOCKED kararı zorunlu. D03 kabul kanıtını inceler; D03'ün kendi çıktısını D02 veya PM bağımsız inceler. Yazar kendi çalışmasını kabul edemez. D02 yalnız güncel tam SHA, yeşil CI ve bağımsız PASS ile birleştirir.

## Test disiplini ve paralel ajan eğitimi

- Her kart kabul ölçütünü uygulamadan önce sabitler. Başarılı senaryo yanında ilgili sınır, hata ve izin-ret senaryoları koşulur. Gerekli testlerden kalan veya atlanan varsa iş kapanmaz. Sonucu yeşile çevirmek için test, eşik veya kapsam gevşetilmez. D12 kanıtı tam commit ve koşu bağlantısıyla kaydeder; D03 bağımsız inceler. Hata düzeltildikten sonra aynı koşulda tekrar ve ilgili regresyon gerekir.
- D10, başlangıçta geliştirmeyle paralel **GM + A01–A15** için rol talimatı, izinli araçlar, sentetik örnekler ve deneme görevlerini hazırlar; D09 taklit GPT yanıtı ve kuyruk simülasyonu, D12 test düzeneği, D03 ayrı kabul senaryoları sağlar. Eğitim burada rol/onboarding ve kontrollü deneme anlamındadır, model ağırlığı eğitimi değildir.
- 1–7. gün: rol, veri ve izin alıştırmaları; 8–14. gün: kontrollü akış simülasyonu, hatada durma ve aktarım; 15–28. gün: regresyon ve bağımsız kabul. Öğretim örnekleriyle kör kabul örnekleri ayrı tutulur. Yetki dışı çağrıyı reddedemeyen veya bütçe/onay sınırını ihlal eden bir ajan etkinleştirilmez.
- Gerçek müşteri verisi, canlı hesap, ücretli API, reklam harcaması ve yayın bu planla açılmaz. Başlangıç onayı öncesi yalnız hazırlık; sonrasında ilk iş sentetik veriyle ve izole ortamda. Eğitim sonucu her işçinin 30 dakikalık turunda ancak değişiklik varsa raporlanır.

## Zorunlu arayüz becerileri
Her SMARTon arayüz işinde, PC ekibinin kullandığı onaylı sürümleriyle `ui-ux-pro-max`, `taste-skill` ve `design-motion-principles` uygulanır. Onaylı bir arayüz ana kılavuzu veya ekran özelinde beceri varsa ilgili iş kartına ayrıca eklenir; başka bir projenin tasarımını veya özel kaynaklarını kopyalamak gerekmez. SMARTon’un kendi tasarım şartları geçerlidir.

- D07/D08 başlarken beceri adı ve kullanılan sürüm/kaynak referansını kartta kaydeder. Sırf isim yazmak yeterli değildir; her becerinin ekrana ne kattığını belirtir. İşçide gerekli onaylı beceri yoksa kart BLOCKED olur; denetim atlanmaz ve onaysız eşdeğer kurulmaz.
- Aynı PR ve tam SHA için 1440 px ile 390 px önce/sonra görüntüleri, klavye kullanımı ve kontrast kontrolü, kullanılan hareketler için azaltılmış hareket davranışı, ilgili arayüz testleri ve bağımsız D03 kararı gerekir. Yeni ekranda “önce” kanıtı: mevcut başlangıç hali veya onaylı tasarım referansı.
- D03 becerilerin fiilen uygulanışını ve kanıtları kontrol eder. Zorunlu beceri/kanıt eksikse D02 birleştirmez.

## Engeli bekletme
- Bir koşu 30 dakika kuyrukta veya bir kart iki tur aynı sebeple beklerse D01 işin gerçek durumunu kontrol eder: son iletişim, kuyruk ve çalışma süresini ayrı yazar. İlk müdahale kapasite veya bağımlılığı düzeltmektir, testi atlamak değil.
- Kritik güvenlik, bütçe, müşteri verisi, canlı yayın riski veya kırmızı ana dal: bir sonraki turu bekleme. Etkilenen işi durdur, kanıtı koru, D02/D03'e bildir. Yetki ya da ticari karar gerekiyorsa sahibine ilet.
- Geçersiz veya atlanmış test PASS değildir. Aynı işi iki işçiye aynı anda atama; bekleyen işçi sonraki bağımsız kartına geçer.
- Ortak VPS’te pilot başında en fazla iki ağır test işi toplam. Kuyruk süresi, CPU/RAM ve disk I/O ölçmeden artırma.
- Kapı tamamlandıysa kontrol ilgili aşama başında değişir; teslim/kapanış veya sahibi durdur dediğinde tekrarlı kontroller kapanır. K00 öncesi yalnız zaten yetkilendirilmiş VPS/HTTPS hazırlığı takip edilir.

Kaynak: [işçi profilleri ve başlangıç planı](README.md) · [asıl P17 planı](../P17_EXECUTION_PLAN.md).
