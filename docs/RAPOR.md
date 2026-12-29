# Sentinel Teknik Proje Raporu

Gerçek zamanlı merkezi sistem izleme, siber güvenlik ve anomali tespit platformu

## İçindekiler

1. [Özet](#1-özet)
2. [Problem Tanımı ve Hedefler](#2-problem-tanımı-ve-hedefler)
3. [Sistem Mimarisi](#3-sistem-mimarisi)
4. [Tespit Yöntemleri ve Kuramsal Temel](#4-tespit-yöntemleri-ve-kuramsal-temel)
5. [Gerçekleştirme](#5-gerçekleştirme)
6. [Deneysel Çalışma](#6-deneysel-çalışma)
7. [Sınırlılıklar](#7-sınırlılıklar)
8. [Sonuç ve Gelecek Çalışmalar](#8-sonuç-ve-gelecek-çalışmalar)
9. [Kaynakça](#9-kaynakça)
10. [Lisans](#10-lisans)

## 1. Özet

Sentinel, bir kurumdaki bilgisayarların donanım, süreç, ağ ve güvenlik durumunu tek bir merkezden izleyen, topladığı günlük
metinlerini bilgi erişimi ve metin analitiği yöntemleriyle aranabilir kılan bir platformdur. İzlenen her bilgisayarda çalışan hafif bir ajan verileri toplar ve HTTPS üzerinden merkezi sunucuya
gönderir. Sunucu veriyi PostgreSQL üzerinde saklar, kural tabanlı ve istatistiksel tespit yöntemlerini çalıştırır,
uyarı üretir ve sonuçları web tabanlı bir yönetim panelinde sunar. Olay kayıtları ve ölçümler ayrıca Elasticsearch'e
aktarılır; arama için Kibana, uzun dönem panolar için Grafana kullanılır.

Raporun öne çıkan sonuçları şunlardır:

- İstatistiksel anomali tespitinde klasik z skoru, etiketli sentetik veride bilgisayar başına günde 228,8 yanlış
  alarm üretmiştir. Projede kullanılan yöntem (taban değerleri ve ardışık ölçüm şartı) aynı veride olayların
  %98,3'ünü yakalarken yanlış alarmı günde 4,8'e indirmiştir (Bölüm 6.2).
- Sabit eşik kuralı tek başına, eklenen işlemci yükü olaylarının yalnızca %6,7'sini yakalayabilmiştir. Bu sonuç,
  bilgisayarın kendi geçmişine göre değerlendirme yapan istatistiksel yöntemin gerekliliğini göstermektedir.
- Tek pencereli başarısız oturum açma kuralı yavaş parola tahmin saldırılarının yalnızca %19'unu
  yakalayabilmiştir. Kurala eklenen ikinci, geniş pencere ile üç saldırı sınıfının tamamı yakalanmış ve yanlış
  uyarı 100 bilgisayar-günde 14,7'den 0,7'ye inmiştir (Bölüm 6.4).
- Kurallar gerçek veriyle de doğrulanmıştır: ajanın geliştirme bilgisayarında topladığı gerçek ölçümlerde,
  bilerek oluşturulan altı gerçek yükün (işlemci, süreç artışı, giden trafik) altısı da 15 ile 20 saniye içinde
  yakalanmış, yük dışındaki sürede alarm üretilmemiştir (Bölüm 6.6).
- Bilgisayarlar arası ilişkilendirme, eğilime dayalı öngörü ve MITRE ATT&CK eşlemesi eklenmiştir: aynı adresten
  birden çok bilgisayara dağıtılmış parola denemeleri, eşiğe ulaşmadan önce bellek ve disk artışı ayrı kurallarla
  bildirilir (Bölüm 4.8 ile 4.10).
- Yük testi, her istekte tüm ölçüm geçmişinin nesne olarak yüklenmesinin darboğaz olduğunu ortaya koymuştur. Sorgunun
  yalnızca gerekli sütunlarla sınırlandırılması, tek sunucu sürecinin işleyebildiği istek sayısını saniyede 90'dan
  205'e çıkarmıştır. Geçmişin bellekte kayan pencere olarak tutulması ve istatistiklerin artımlı güncellenmesi
  istek başına maliyeti geçmiş uzunluğundan bağımsız kılmış ($O(H)$ yerine $O(1)$) ve bu değeri 440'ın üzerine
  taşımıştır; tespit sonuçları değişmemiştir (Bölüm 4.7 ve 6.5).
- Ajan olayları en az bir kez teslim eder, sunucu yinelenenleri olay kimliğiyle ayıklar. Gerçek ajan ve gerçek
  sunucuyla yapılan kesinti deneyinde, sunucu kesintisi, ajanın öldürülmesi ve yanıtın kaybolması durumlarında
  24 olayın 24'ü sırasıyla ve bir kez saklanmıştır (Bölüm 6.7).
- Yönetici işlem kaydı bir özet zinciriyle korunur; sonradan değiştirilen veya silinen bir kayıt doğrulamada
  saptanır. Sunucunun dışında saklanan bir mühür, zincirin baştan yazılmasını da ortaya çıkarır; sunucu
  mührü her gün kendiliğinden alıp bildirim kanallarına gönderebilir (Bölüm 4.11).
- Uyarının açılmasından sonrası da işlenir: ele alınmayan uyarı yükseltilir, ciddi uyarı kılavuz adımlarıyla vaka açar,
  kapanış nedenleri ve ölçümler hangi eşiğin uymadığını gösterir (Bölüm 4.12).
- Olay kayıtları bilgi erişimi yöntemleriyle aranır. Etiketli gerçek günlüklerde BM25 ve iki dilli eş anlamlılar, önceki alt dize
  aramasının ortalama kesinliğini (MAP) 0,127'den 0,771'e çıkarmıştır; Türkçe sorgu İngilizce kayıtları bulur (Bölüm 4.13 ve 6.8).

## 2. Problem Tanımı ve Hedefler

Kurum ağlarında güvenlik olaylarının büyük bölümü uç noktalarda başlar: yetkisiz bir süreç çalışır, güvenlik
duvarı kapatılır, sistem dosyaları değiştirilir ya da bir hesaba parola tahmin saldırısı yapılır. Bu işaretler tek
tek bilgisayarlarda dağınık halde bulunduğunda fark edilmeleri güçtür. Projenin amacı bu işaretleri merkezi olarak
toplamak, otomatik olarak değerlendirmek ve yöneticiye önceliklendirilmiş biçimde sunmaktır.

Proje ilk olarak tek bilgisayarda çalışan bir masaüstü uygulaması olarak önerilmiştir. Danışman değerlendirmesi
sonucunda tasarım aşağıdaki gereksinimlere göre yeniden kurulmuştur:

| Gereksinim | Karşılandığı yer |
| --- | --- |
| Masaüstü yerine merkezi web uygulaması | FastAPI sunucusu ve React yönetim paneli |
| İzlenen bilgisayar sayısında sınır olmaması | Kendiliğinden kayıt olan ajanlar, bilgisayar başına ayrı erişim anahtarı |
| İstemcilerde veri toplayıp gönderen ajan | `agent/` altındaki Python ajanı (Windows, Linux, macOS) |
| Merkezi log toplama | İşletim sistemi günlüklerinin ajan tarafından aktarılması, olay kayıtları |
| Kibana, Elasticsearch ve Grafana ile loglama | Toplu log aktarımı, hazır veri görünümleri ve pano |
| SQLite yerine PostgreSQL | Tüm kalıcı veri PostgreSQL üzerinde, JSONB alanlarıyla |

Tasarımda ayrıca şu hedefler gözetilmiştir: ajan izlenen bilgisayarda port açmamalı ve uzaktan komut
çalıştırmamalıdır; sunucuya erişilemediğinde olay kaybı yaşanmamalıdır; yardımcı servislerin (Elasticsearch)
arızası veri kabulünü durdurmamalıdır; tespit kuralları veritabanından bağımsız olarak sınanabilmelidir.

## 3. Sistem Mimarisi

### 3.1 Bileşenler

```mermaid
flowchart LR
    subgraph Istemciler["İzlenen bilgisayarlar"]
        A1["Sentinel Ajanı<br/>Windows"]
        A2["Sentinel Ajanı<br/>Linux / macOS"]
    end

    subgraph Merkez["Merkezi sunucu"]
        N["Nginx<br/>web arayüzü + ters vekil"]
        S["Sentinel API<br/>FastAPI"]
        D["Tespit motoru"]
        P[("PostgreSQL")]
        E[("Elasticsearch")]
        K["Kibana"]
        G["Grafana"]
    end

    U["Yönetici<br/>web tarayıcısı"]

    A1 & A2 -- "HTTPS / JSON" --> N
    N --> S
    S --> D
    S --> P
    S -- "toplu log aktarımı" --> E
    E --> K
    P --> G
    E --> G
    U -- "HTTPS + WebSocket" --> N
```

| Bileşen | Teknoloji | Sorumluluk |
| --- | --- | --- |
| Ajan | Python, psutil, PowerShell (CIM), journald, macOS birleşik günlüğü | Veri toplama, arabellekleme, gönderim |
| Sunucu | Python, FastAPI, SQLAlchemy (asenkron), asyncpg | Veri kabulü, tespit, REST API, WebSocket |
| Web paneli | React, TypeScript, Vite | İzleme, uyarı yönetimi, raporlama, ayarlar |
| Veritabanı | PostgreSQL 16 | Bilgisayar, ölçüm, olay, uyarı ve ayar kayıtları |
| Log altyapısı | Elasticsearch, Kibana | Olay ve ölçümlerin aranabilir biçimde saklanması |
| Panolar | Grafana | Ölçüm panoları ve eğilim analizi |

### 3.2 Ajan

Ajan, toplayıcıların (ölçüm, süreç, bağlantı, güvenlik denetimi, dosya bütünlüğü, USB, işletim sistemi günlüğü)
her birini kendi aralığında çalıştıran bir zamanlayıcıdan oluşur. Ölçümler beş saniyede bir gönderilir; süreç ve
bağlantı listeleri on beş saniyede, günlük taraması otuz saniyede, dosya bütünlüğü altmış saniyede, güvenlik
denetimi beş dakikada bir aynı isteğe eklenir. Yavaş toplayıcılar ayrı iş parçacıklarında çalışır ve sonuçlarını
ana döngüye devreder; böylece uzun süren bir PowerShell sorgusu ölçüm gönderimini geciktirmez.

Olaylar 5000 kayıtlık bir arabellekte tutulur ve yalnızca sunucu isteği kabul ettiğinde arabellekten çıkarılır.
Gönderim başarısız olduğunda ajan üstel olarak artan ve 60 saniye ile sınırlanan bir bekleme süresi uygular.

İşletim sistemi günlüklerinin tamamı aktarılmaz. Ajan yalnızca güvenlik izlemesi açısından anlamlı kayıtları
seçer: başarısız oturum açma (Windows olay kimliği 4625), hesap kilitlenmesi (4740), hesap oluşturma ve silme
(4720, 4726), güvenlik grubuna üye ekleme (4728, 4732, 4756), denetim günlüğünün temizlenmesi (1102), denetim
ilkesinin değişmesi (4719), yeni servis kurulumu (7045) ve hata düzeyindeki sistem ve uygulama kayıtları. Linux
üzerinde aynı sınıflar journald kayıtlarından, macOS üzerinde birleşik günlükten çıkarılır. Her kayıt ortak bir
biçime dönüştürülür ve anlamı bilinen kayıtlara bir `kind` alanı eklenir; sunucudaki ilişkilendirme bu alan
üzerinden yapılır ve işletim sisteminden bağımsızdır.

### 3.3 Kayıt ve kimlik doğrulama

Ajan ilk çalıştırmada ortak kayıt anahtarını sunarak sunucuya kaydolur ve yalnızca kendisine ait rastgele bir
erişim anahtarı alır. Sunucu bu anahtarın yalnızca SHA-256 özetini saklar; veritabanının sızması ajan
anahtarlarını açığa çıkarmaz. Kayıt anahtarının karşılaştırılması sabit zamanlı yapılır. Yönetici oturumları
bcrypt ile özetlenmiş parolalara ve imzalı, süreli oturum belirteçlerine dayanır; art arda başarısız giriş
denemeleri geçici olarak engellenir. Yönetici ve izleyici olmak üzere iki rol vardır.

İmzalı bir belirteç tek başına geri alınamaz: süresi dolana kadar geçerlidir. Bu nedenle her giriş ayrıca bir oturum
satırı açar, belirteç bu satırın kimliğini taşır ve her istekte satırın varlığı denetlenir. Çıkış yapmak, bir oturumu
sonlandırmak veya parolayı değiştirmek satırı siler; kopyalanmış bir belirteç o andan sonra işe yaramaz. Son kullanım
zamanı en çok dakikada bir yazılır, böylece okuma istekleri yazma yüküne dönüşmez. Tarayıcı WebSocket isteğine başlık
ekleyemediği için belirteç adreste değil, alt protokol alanında taşınır: adresler erişim günlüklerine yazılır. Canlı
bağlantı oturumla birlikte kapanır.

Ortak kayıt anahtarının yanında süresi, kullanım sayısı ve etiketi olan anahtarlar oluşturulabilir. Son kullanım hakkını
iki bilgisayarın paylaşmaması için satır kayıt sırasında kilitlenir; bilinen bir bilgisayarın geri dönmesi kullanım
sayılmaz. Bir ajan engellendiğinde erişim anahtarı rastgele bir değerle değiştirilir ve kayıt isteği 423 ile yanıtlanır.
403 yerine 423 seçilmiştir: ajan 403 yanıtında kendini sonlandırır, diğer hatalarda beklemeye geçer; böylece engel
kalktığında bilgisayara gitmeden yeniden bağlanır.

### 3.4 Veri akışı

1. Ajan `POST /api/agent/ingest` isteğiyle ölçümü ve varsa listeleri, denetim sonucunu ve olayları gönderir.
2. Sunucu bilgisayarın son 120 dakikalık ölçüm geçmişini okur, yeni ölçümü kaydeder ve tespit kurallarını çalıştırır.
3. Bulgular mevcut uyarılarla karşılaştırılır: yeni bulgu için uyarı açılır, süren bulgu için uyarı güncellenir,
   ortadan kalkan durum için uyarı kapatılır. Bilgisayarın risk puanı yeniden hesaplanır.
4. İşlem tek bir veritabanı işlemi olarak onaylanır. Olay ve ölçüm belgeleri bellekteki sınırlı bir kuyruğa
   eklenir ve arka planda toplu olarak Elasticsearch'e yazılır.
5. Açık paneller WebSocket üzerinden haberdar edilir.

### 3.5 Veri modeli

| Tablo | İçerik |
| --- | --- |
| `hosts` | Bilgisayar kimliği, donanım bilgisi, anahtar özeti, son görülme zamanı, risk puanı, son ölçüm |
| `metric_samples` | Zaman damgalı ölçümler; `(host_id, ts)` dizini |
| `snapshots` | Yavaş değişen listelerin (süreçler, bağlantılar, güvenlik denetimi) yalnızca son hali |
| `events` | Olay kayıtları; ayrıntılar JSONB alanında. Ajanın olaya verdiği kimlik, bilgisayar başına tekil dizinle saklanır |
| `alerts` | Uyarılar; kural anahtarı, önem, durum, tekrar sayısı, ilk ve son görülme zamanı. Bir bilgisayarda bir kural için en çok bir etkin uyarı bulunabilir (kısmi tekil dizin) |
| `settings` | Panelden değiştirilebilen eşikler, izleme listeleri ve ilkeler (saklama, müdahale hedefi, uyarı sonrası kurallar, günlük bakım, ağ kısıtlaması) |
| `users` | Yönetici ve izleyici hesapları |
| `mutes` | Süreli susturmalar: kural öneki, bilgisayar, bitiş zamanı, gerekçe |
| `cases`, `case_tasks`, `case_notes` | Vakalar, görevleri ve notları |
| `custom_rules`, `indicators` | Kuruma özel tespit kuralları ve gösterge listesi |
| `threshold_profiles`, `maintenance_plans` | Etikete göre eşikler ve tekrarlayan bakım planları |
| `host_assets` | Varlık kaydı: bilgisayarın sahibi, yeri, demirbaş numarası ve kritikliği |
| `case_evidence` | Vakaya bağlı dosyaların adı, boyutu ve SHA-256 özeti; dosyanın kendisi saklanmaz |
| `panel_sessions` | Açık panel oturumları: hesap, adres, istemci, son kullanım, bitiş |
| `enrollment_keys`, `blocked_agents` | Süreli kayıt anahtarlarının özeti; engellenen bilgisayarlar |
| `host_notes`, `case_reviews` | Bilgisayar günlüğü; kapanan vakanın değerlendirmesi |
| `software_rules` | Yazılım ilkesi: yasak programlar ve izin verilen en düşük sürümler |
| `second_factors`, `api_keys` | İki adımlı doğrulamanın maskelenmiş gizli değeri; salt okunur anahtarların özeti |
| `audit_log` | Yönetici işlem kaydı; her kayıt kendi özetini ve önceki kaydın özetini taşır (Bölüm 4.11) |

Süreç ve bağlantı listelerinin yalnızca son halinin saklanması bilinçli bir tercihtir: bu listeler büyüktür ve
geçmişleri tespit için kullanılmaz. Ölçüm ve olay kayıtları yapılandırılabilir bir süre (varsayılan 14 gün)
sonunda PostgreSQL'den silinir; uzun dönem saklama Elasticsearch'in görevidir.

## 4. Tespit Yöntemleri ve Kuramsal Temel

Tespit motoru (`server/app/detection.py`) saf fonksiyonlardan oluşur: her kural, ajan verisini ve eşikleri alır,
bulgu listesi döndürür. Veritabanı erişimi yalnızca geçmişin okunduğu ve bulguların uyarıya dönüştürüldüğü iki
fonksiyonda bulunur. Bu ayrım kuralların veritabanı olmadan sınanmasını ve Bölüm 6'daki deneylerde üretimdeki
kodun aynen çağrılmasını sağlar.

### 4.1 Durum bulguları ve olay bulguları

Her bulgu bir kural anahtarıyla tanımlanır (örneğin `perf.cpu`, `sec.firewall`, `evt.integrity:<yol>`). Anahtar
aynı kaldığı sürece tek bir uyarı açık tutulur; bu, süren bir sorunun her ölçümde yeni uyarı üretmesini engeller.
Bulgular iki sınıfa ayrılır:

- **Durum bulguları** her değerlendirmede ya vardır ya yoktur (yüksek işlemci kullanımı, kapalı güvenlik duvarı).
  İlgili kural grubu değerlendirildiğinde bulgu artık üretilmiyorsa uyarı kendiliğinden kapatılır.
- **Olay bulguları** (`evt.` öneki) bir kez gerçekleşen bir şeyi bildirir (dosya değişikliği, yeni servis,
  denetim günlüğünün temizlenmesi). Bu uyarılar bir yönetici kapatana kadar açık kalır; tekrarlar sayaçta izlenir.

Kendiliğinden kapatma yalnızca o istekte değerlendirilen kural grupları için yapılır. Örneğin süreç listesi
içermeyen bir istek, süreç uyarılarını kapatmaz. Bu kural, farklı aralıklarla gelen verilerin birbirinin
uyarılarını yanlışlıkla kapatmasını önler.

### 4.2 Sürekli eşik aşımı kuralı

İşlemci ve bellek kullanımı için uyarı, değer eşiği art arda $N$ ölçüm boyunca aştığında üretilir:

```math
x_t \ge L \;\wedge\; x_{t-1} \ge L \;\wedge\; \dots \;\wedge\; x_{t-N+1} \ge L
```

Tek ölçümlük zirveler olağandır (uygulama başlatma, derleme, tarama). Bir ölçümün zararsız bir nedenle eşiği
aşma olasılığı $p$ ise ve aşımlar bağımsız kabul edilirse, $N$ ardışık aşımın olasılığı $p^N$ olur; yanlış alarm
oranı $N$ ile üstel olarak düşer. Bedeli, gerçek bir aşırı yükün en erken $(N-1)\,\Delta t$ sonra bildirilmesidir
($\Delta t = 5$ saniye). Uygulamada aşımlar bağımsız değildir, bu nedenle azalma kuramsal değerden yavaştır;
gerçek davranış Bölüm 6.3'te ölçülmüştür. Varsayılan değer $N = 3$'tür.

### 4.3 İstatistiksel anomali tespiti

Sabit eşikler, bir bilgisayarın kendi olağan davranışından sapmasını göremez: genellikle %15 işlemci kullanan
bir bilgisayarın dakikalarca %70 kullanması, %90 eşiğini hiç aşmadığı halde incelenmesi gereken bir durumdur.
Bu nedenle işlemci, bellek, giden ağ trafiği ve süreç sayısı her bilgisayarın kendi yakın geçmişine göre de
değerlendirilir.

**Temel ölçüt.** Bilgisayarın son 120 dakikadaki ölçümleri taban dönemi $B$ olarak alınır. Yeni bir $x$ değeri
için z skoru

```math
z(x) = \frac{x - \mu_B}{\sigma_B}
```

biçiminde hesaplanır; burada $\mu_B$ ve $\sigma_B$ taban döneminin ortalaması ve standart sapmasıdır. Bu ölçüt
istatistiksel süreç kontrolündeki Shewhart kontrol grafiklerinin üç sigma kuralıyla aynı düşünceye dayanır [2].
Dağılım normal olsaydı $z \ge 3$ olasılığı yaklaşık 0,00135 olurdu. Bilgisayar başına günde 17.280 ölçüm
alındığı için bu, kusursuz biçimde normal dağılan bir ölçüde bile günde yaklaşık 23 yanlış alarm demektir.
Gerçek ölçüler ise normal dağılmaz: ağ trafiği ağır kuyrukludur, işlemci yükü öz ilişkilidir. Klasik z skoru bu
yüzden doğrudan kullanılamaz; aşağıdaki üç düzeltme uygulanmıştır.

**Sapma tabanı.** Çok durağan bir taban döneminde $\sigma_B$ sıfıra yaklaşır ve önemsiz değişiklikler çok büyük
z skorları üretir. Paydaya bir alt sınır konmuştur:

```math
z(x) = \frac{x - \mu_B}{\max\left(\sigma_B,\; 0{,}1\,|\mu_B|,\; 1\right)}
```

Böylece bir sapmanın anomali sayılması için hem istatistiksel olarak hem de ortalamaya oranla (en az ortalamanın
onda biri ölçeğinde) büyük olması gerekir.

**İşletimsel taban.** İstatistiksel olarak büyük ama işletim açısından önemsiz sapmalar elenir: işlemci ve
bellek için %50'nin, giden trafik için 1 MB/sn'nin, süreç sayısı için 50'nin altındaki değerler anomali olarak
değerlendirilmez. Örneğin işlemci kullanımının %3'ten %12'ye çıkması kat olarak büyük, etki olarak önemsizdir.

**Ardışık ölçüm şartı.** Sürekli eşik kuralındaki düşünce anomali kuralına da uygulanır. En yeni $N$ ölçüm
(güncel ölçüm ve ondan önceki $N-1$ ölçüm) aday kümesi $C$ olarak alınır ve karar, adayların en düşük skoruna
göre verilir:

```math
s = \min_{x \in C} z(x), \qquad \text{anomali} \iff s \ge \tau
```

En küçüğün alınması, sapmanın $N$ ölçümün tamamında sürmesi şartına denktir. Normal ölçümler arasındaki tek bir
aykırı değer, ne kadar büyük olursa olsun düşük skor alır. Aday ölçümler taban döneminden çıkarılır
($B$, adaylardan önceki ölçümlerden oluşur); aksi halde incelenen sapma kendi ortalamasını ve standart sapmasını
yükselterek skorunu düşürürdü.

Bu şart projenin ilk sürümünde yoktu. Bölüm 6.2'deki deney, tek ölçüme dayalı kararın zararsız kısa zirvelerin
neredeyse tamamında alarm ürettiğini göstermiş ve yöntem bu ölçüme dayanarak değiştirilmiştir.

**Önem derecesi.** $s \ge \tau$ için orta, $s \ge 2\tau$ için yüksek önem atanır. Varsayılan eşik $\tau = 3$,
taban dönemi için gereken en az ölçüm sayısı 60'tır (5 dakika); daha kısa geçmişi olan bilgisayarlarda
istatistiksel değerlendirme yapılmaz.

**Sağlam taban seçeneği.** Ortalama ve standart sapma, taban dönemindeki aykırı değerlerden etkilenir. Bu
nedenle ortanca ve ölçeklenmiş ortanca mutlak sapma ($1{,}4826 \cdot \text{MAD}$) kullanan sağlam bir seçenek de
gerçekleştirilmiş ve aynı veride denenmiştir (Bölüm 6.2). Sonuç beklenenin tersi olmuştur: ağır kuyruklu ağ
trafiğinde MAD yayılımı olduğundan küçük gösterdiği için yanlış alarm artmıştır. Seçenek kodda
(`robust_baseline`) durmaktadır, ancak varsayılan yöntem ortalama ve standart sapmadır.

**Bilinen zayıflık.** Taban dönemi kayan bir penceredir; uzun süren bir anomali zamanla tabanın parçası olur ve
skor düşer. Benzer biçimde çok yavaş artan bir değer (bellek sızıntısı) taban tarafından izlenir ve geç fark
edilir. Bu davranış Bölüm 6.2'de ölçülmüştür.

### 4.4 Başarısız oturum açma kuralı

Parola tahmin saldırıları (MITRE ATT&CK T1110 [5]) tek tek bakıldığında olağan görünen kayıtlardan oluşur; anlam
ancak sayıldıklarında ortaya çıkar. Sunucu, bir bilgisayardan başarısız oturum açma kaydı geldiğinde o
bilgisayarın son $W$ dakikadaki başarısız deneme sayısını hesaplar:

```math
c_W(t) = \left|\{\, e : e.\text{tür} = \text{başarısız oturum açma},\; t - W < e.t \le t \,\}\right|
```

Tek pencereli bir kuralın kuramsal sınırı açıktır: dakikada $k/W$ denemeden yavaş ilerleyen bir saldırgan eşiğin
altında kalır. $W$ büyütülürse yavaş saldırılar yakalanır, ancak aynı eşikle kullanıcıların olağan yazım hataları
da pencerede birikir. Bu nedenle kural iki pencereyle değerlendirilir:

```math
\text{uyarı} \iff c_{W_1}(t) \ge k_1 \;\vee\; c_{W_2}(t) \ge k_2, \qquad W_1 < W_2
```

Kısa pencere ($k_1 = 8$, $W_1 = 10$ dakika) ani bir deneme patlamasını saniyeler içinde yakalar. Uzun pencere
($k_2 = 10$, $W_2 = 60$ dakika) kısa pencerenin altında kalacak biçimde zamana yayılmış denemeleri yakalar. İki
örüntü aynı kural anahtarını paylaşır; bir saldırı tek uyarı olarak izlenir ve uyarının ayrıntısında hangi
örüntünün tetiklediği belirtilir. Varsayılan değerler Bölüm 6.4'teki ölçüme göre seçilmiştir.

Sayım olay zamanına göre yapılır; ajan kayıtları gecikmeli teslim etse bile pencereler doğru hesaplanır. Uyarıya
iki bilgi daha eklenir: denemelerin en sık geldiği kaynak adres ve hedef alınan farklı kullanıcı sayısı. Beş
veya daha fazla farklı hesabın hedef alınması, tek parolanın çok sayıda hesapta denendiği parola püskürtme
saldırısının (T1110.003) işaretidir ve uyarı açıklamasında belirtilir.

Bilgisayar başına sayımın sınırı şudur: denemelerini çok sayıda bilgisayara dağıtan bir saldırgan her
bilgisayarda iki pencerenin de altında kalır. Bu durum bilgisayarlar arası ilişkilendirmeyle ele alınmıştır
(Bölüm 4.8). Saatte $k_2$ denemeden yavaş ilerleyen tek bilgisayarlı bir saldırı ise yakalanmaz.

### 4.5 Kural tabanlı denetimler

| Grup | Kural | Önem |
| --- | --- | --- |
| Başarım | Disk doluluğu eşiğin üzerinde (%97 ve üzeri yüksek); sıcaklık eşiğin üzerinde | Orta, yüksek |
| Süreç | Süreç adı izleme listesindeki bir ifadeyi içerir (örneğin mimikatz, xmrig) | Kritik |
| Süreç | Çalıştırılabilir dosya geçici bir dizindedir | Orta |
| Ağ | İzleme listesindeki bir porta dış adrese bağlantı | Yüksek |
| Ağ | FTP, Telnet, RDP veya VNC portu dış bağlantı kabul ediyor | Orta |
| Ağ | Eş zamanlı bağlantı sayısı eşiğin üzerinde | Orta |
| Güvenlik | Güvenlik duvarı kapalı; antivirüs veya gerçek zamanlı koruma kapalı | Yüksek, kritik |
| Güvenlik | Antivirüs imzaları veya işletim sistemi güncellemeleri gecikmiş | Orta |
| Güvenlik | Önceki denetimde bulunmayan yeni başlangıç öğesi | Orta |
| Bütünlük | İzlenen dosyanın SHA-256 özeti değişmiş, dosya silinmiş veya eklenmiş | Yüksek, orta |
| Günlük | Denetim günlüğü temizlenmiş (T1070.001 [6]); denetim ilkesi değişmiş | Kritik, yüksek |
| Günlük | Yeni servis, yeni hesap, güvenlik grubuna üye ekleme, hesap kilitlenmesi | Orta, yüksek |
| Günlük | Kısa veya uzun pencerede eşiği aşan başarısız oturum açma denemeleri (Bölüm 4.4) | Yüksek |
| Günlük | Aynı kaynak adresin birden çok bilgisayarda başarısız oturum açma denemesi (Bölüm 4.8) | Kritik |
| Başarım | Bellek veya disk kullanımının eğilimi eşiğe yakın zamanda ulaşılacağını gösteriyor (Bölüm 4.9) | Orta, yüksek |
| Ağ | Bir önceki bildirimde açık olmayan bir port dış bağlantı kabul etmeye başlamış | Orta |
| Ajan | Ajan saati sunucu saatinden 300 saniyeden fazla sapıyor | Orta |
| Ajan | Bilgisayardan 90 saniyedir veri alınamıyor | Yüksek |
| Başarım | Ekran kartı sıcaklığı eşiğin üzerinde | Yüksek |
| Başarım | Bellek baskısı altındayken (%75 ve üzeri) takas alanı doluluğu eşiğin üzerinde | Düşük |
| Başarım | Pilden çalışan bilgisayarda pil seviyesi eşiğin altında; kesintisiz çalışma süresi eşiğin üzerinde | Düşük |
| Süreç | Sistem sürecinin adını taşıyan süreç sistem dizini dışından çalışıyor (T1036.005 [11]) | Kritik |
| Ağ | Bir süreç iç ağdaki çok sayıda adresin aynı portuna veya tek bir adresin çok sayıda portuna bağlı | Yüksek |
| Ağ | Bir komut yorumlayıcısı (bash, cmd, powershell) doğrudan ağ bağlantısı kurmuş | Yüksek |
| Güvenlik | Kullanıcı Hesabı Denetimi (UAC) kapalı; başlangıç öğesi geçici dizindeki bir programı gösteriyor | Yüksek |
| Bütünlük | Tek bildirimde eşik sayısında veya daha çok izlenen dosya değişmiş | Kritik |
| Günlük | Kullanıcı hesabı silinmiş; yönetici yetkisiyle izleme listesindeki bir komut çalıştırılmış | Orta |
| Ajan | Bildirilen çalışma süresi gerilemiş (yeniden başlatma); bilgisayar adı değişmiş | Düşük, orta |
| Süreç | Belge uygulaması veya web sunucusu süreci komut yorumlayıcısı başlatmış | Kritik |
| Süreç | Çift uzantılı program; adı nokta ile başlayan dosyadan çalışan süreç | Yüksek |
| Süreç | İzleme listesindeki bir uzaktan erişim aracı çalışıyor | Orta |
| Ağ | İnternete SMB bağlantısı; internetteki bir adresten uzaktan erişim portuna bağlantı | Yüksek |
| Ağ | Komut yorumlayıcısı port dinliyor; engelli adrese bağlantı; işlemci yoğunken madencilik havuzu portuna bağlantı | Kritik |
| İlişkilendirme | Geçici dizinden çalışan süreç internete bağlı; aynı zararlı süreç birden çok bilgisayarda; uyarılar birden çok saldırı aşamasını kapsıyor (Bölüm 4.8) | Kritik |

Güvenlik denetiminde "bilinmiyor" ile "kapalı" ayrı tutulur: ajan bir bilgiyi okuyamadığında (yetki eksikliği,
desteklenmeyen platform) uyarı üretilmez; uyarı yalnızca korumanın kapalı olduğu kesin olarak okunduğunda açılır.
Ağ kuralları geri döngü ve yerel bağlantı adreslerini dış adres saymaz.

Tarama kuralları bağlantıları süreç bazında sayar: iç ağ taramasında bir sürecin aynı uzak portta bağlı olduğu
özel ağ adresleri, port taramasında bir sürecin tek bir adreste bağlı olduğu farklı portlar sayılır. Sayımın
süreç bazında yapılması, her biri birkaç bilgisayara bağlanan farklı programların toplanarak yanlış uyarı
üretmesini önler; iç ağ taramasının özel adreslerle sınırlanması, çok sayıda genel adrese aynı porttan bağlanan
tarayıcıları kapsam dışında bırakır. Takas alanı kuralı yalnızca bellek de baskı altındayken değerlendirilir:
bellek boşaldıktan sonra dolu kalan takas alanı önceki bir yoğunluğun izidir ve müdahale gerektirmez. Yeniden
başlatma, bildirilen çalışma süresinin bir önceki bildirime göre 60 saniyeden fazla gerilemesiyle tanınır; daha
küçük gerilemeler saat düzeltmesi sayılır.

### 4.6 Risk puanı

Bilgisayarın risk puanı, kapatılmamış uyarılarının önem ağırlıklarının toplamıdır ve 100 ile sınırlandırılır:

```math
R = \min\left(100,\; \sum_{a \in \text{açık uyarılar}} w(a)\right), \qquad w = \{\text{kritik}: 40,\ \text{yüksek}: 25,\ \text{orta}: 10,\ \text{düşük}: 4\}
```

Ağırlıklar, tek bir kritik bulgunun birkaç orta düzey bulgudan daha üst sırada yer almasını ve üç kritik bulgunun
puanı doyurmasını sağlayacak biçimde seçilmiştir. Puan bir olasılık değildir; bilgisayarları inceleme önceliğine
göre sıralamak için kullanılan sıralı bir ölçüdür.

**Güvenlik duruş puanı.** Risk puanı "şu anda ne yanlış" sorusunu açık uyarılardan yanıtlar; duruş puanı
"bilgisayar ne kadar hazırlıklı" sorusunu son güvenlik denetiminden yanıtlar (`server/app/posture.py`,
`GET /api/hosts/{id}/posture`). Dokuz denetimin her biri bir ağırlık taşır: güvenlik duvarı 20, antivirüs 20,
işletim sistemi güncelliği 15, gerçek zamanlı koruma 10, Kullanıcı Hesabı Denetimi 10, dışa açık riskli servis
bulunmaması 10, imza güncelliği 5, geçici dizinden başlangıç öğesi bulunmaması 5, disklerde boş alan 5. Puan,
geçen denetimlerin ağırlığının okunabilen denetimlerin ağırlığına oranıdır; ajanın okuyamadığı bir denetim (örneğin
Linux'ta Kullanıcı Hesabı Denetimi) paya da paydaya da girmez, böylece bir platform sunmadığı bir ayar yüzünden
puan kaybetmez. Puan A (90 ve üzeri) ile F (40'ın altı) arasında harfle de gösterilir.

### 4.7 Hesaplama maliyeti ve artımlı istatistik

Bir veri kabul isteğinin maliyetini istatistiksel değerlendirme belirler. İlk gerçekleştirmede her istekte
$H$ ölçümlük geçmiş veritabanından okunuyor, dört ölçü için ortalama ile standart sapma baştan hesaplanıyordu;
zaman maliyeti $O(H)$ idi. Beş saniyelik aralık ve 120 dakikalık pencere ile $H = 1440$ olur. Oysa pencere
her raporda bir ölçüm kazanır ve en çok birkaç ölçüm yitirir; istatistiklerin baştan hesaplanması gerekmez.

**Kayan pencerede artımlı hesap.** Her bilgisayarın penceresi sunucu sürecinin belleğinde tutulur
(`server/app/series.py`). Her ölçü için iki toplam saklanır:

```math
S_1 = \sum_{i} (x_i - r), \qquad S_2 = \sum_{i} (x_i - r)^2
```

Burada $r$, verinin yakınında seçilen sabit bir referans değeridir. Pencereye giren ölçümün katkısı toplamlara
eklenir, pencereden çıkan ölçümün katkısı çıkarılır; her iki işlem de sabit sayıda aritmetik işlemdir. $n$
ölçümlük taban döneminin ortalaması ve standart sapması toplamlardan doğrudan elde edilir:

```math
\mu_B = r + \frac{S_1}{n}, \qquad \sigma_B^2 = \frac{S_2}{n} - \left(\frac{S_1}{n}\right)^2
```

Aday ölçümler taban döneminin dışında tutulduğu için (Bölüm 4.3) en yeni $N-1$ ölçümün katkısı sorgu anında
toplamlardan düşülür; $N$ sabit olduğundan (varsayılan 3) bu da sabit maliyetlidir. Eğilim kuralı pencereden en
çok 120 nokta seçer ve o da $H$ ile büyümez.

**Sayısal kararlılık.** Varyansı iki büyük sayının farkı olarak hesaplamak, değerler büyük ve yayılım küçük
olduğunda anlamlı basamakların tamamını yok edebilir [12, 13]. Örneğin $5 \cdot 10^9$ düzeyinde seyreden ve
standart sapması 0,5 olan bir trafik ölçüsünde ham karelerin toplamı $10^{22}$ mertebesindedir; çift duyarlıklı
sayıların yaklaşık 16 basamağı bu büyüklükte birler basamağını bile taşıyamaz. İki önlem alınmıştır. Birincisi,
toplamlar ham değerler üzerinden değil referansa uzaklıklar üzerinden tutulur ($r = 0$ yerine veriye yakın bir
$r$); kareler toplamı böylece verinin büyüklüğüyle değil yayılımıyla orantılı kalır [13]. İkincisi, her 1024
güncellemede toplamlar bellekteki ölçümlerden yeniden kurulur ve referans o andaki ortalamaya çekilir; tek tek
toplama ve çıkarmaların yuvarlama hatası sınırsız birikemez. Yeniden kurma $O(H)$ maliyetlidir, ancak $H$
mertebesinde güncellemede bir kez yapıldığı için güncelleme başına ortalama maliyet sabit kalır. Yuvarlama
sonucu sıfırın hemen altına düşen bir varyans sıfır kabul edilir. Z skorunun paydasındaki alt sınır
($\max(\sigma_B, 0{,}1|\mu_B|, 1)$) da küçük $\sigma_B$ hatalarının karara yansımasını engeller.

**Eşdeğerliğin doğrulanması.** Kurallar geçmişi iki biçimde okuyabilir: bir listeden (istatistikler standart
kütüphaneyle baştan hesaplanır; testler ve deneyler bunu kullanır) veya kayan pencereden. İki biçim aynı ölçüm
dizileri üzerinde karşılaştırılmıştır (`server/tests/test_series.py`): pencerenin yirmi katı uzunluğundaki
(30.000 ölçüm) bir dizide standart sapmanın göreli farkı $10^{-6}$'nın altında kalmış; yukarıdaki
$5 \cdot 10^9$ örneğinde pencere 0,5'lik sapmayı $10^{-3}$'ten küçük hatayla vermiş, ham karelerle yapılan
hesap ise kullanılamaz sonuç üretmiştir; kurallar iki biçimden aynı bulguları, aynı açıklama metni ve
ayrıntılarla üretmiştir. Bölüm 6.2 ile 6.4'teki tespit deneyi değişiklikten sonra yeniden çalıştırılmış ve sonuç
dosyası aynı kalmıştır.

**Bellek ve tutarlılık.** Pencere, ölçü başına paketlenmiş bir çift duyarlıklı sayı dizisidir; dolu bir pencere
bilgisayar başına 100 KB'nin altında yer tutar. Bellekte en son rapor gönderen 2000 bilgisayarın penceresi
tutulur (`SENTINEL_HISTORY_CACHE_HOSTS`); sınırın dışına düşen bir bilgisayarın penceresi sonraki raporunda
veritabanından yeniden kurulur. Sınır yalnızca maliyeti etkiler, sonucu etkilemez. Veritabanı asıl kaynak olmayı
sürdürür: bir ölçüm pencereye ancak onu saklayan işlem tamamlandıktan sonra girer, ve her raporda veritabanına
pencerenin en yeni ölçümünden sonra saklananlar sorulur. Tek sunucu sürecinde bu sorgu boş döner; birden çok
süreçte diğer süreçlerin sakladıklarını getirir, böylece her süreç aynı geçmişi değerlendirir. Sunucu yeniden
başladığında her bilgisayarın ilk raporu geçmişi bir kez okur. Sağlam taban seçeneğindeki ortancanın artımlı bir
biçimi yoktur; bellekteki değerlerden $O(H)$ ile hesaplanır, ancak veritabanı sorgusu yine yapılmaz.

Sonuç olarak istatistiksel değerlendirmenin istek başına zaman maliyeti $O(H)$'den $O(1)$'e iner (yeniden kurma
dahil, ortalama maliyet olarak); bellek maliyeti bilgisayar başına $O(H)$'dir. Diğer kurallar gönderilen
listelerin uzunluğuyla doğrusaldır. Uyarı eşleştirmesi bilgisayarın açık uyarı sayısıyla doğrusaldır ve tek
sorguyla yapılır. Ölçülen etki Bölüm 6.5'te verilmiştir.

### 4.8 Bilgisayarlar arası ilişkilendirme

Buraya kadarki kuralların tamamı tek bir bilgisayarın verisine bakar. Merkezi toplamanın asıl kazancı, tek tek
bilgisayarlarda görülemeyen örüntülerin görülebilmesidir. Bunun ilk uygulaması parola tahmin saldırıları
içindir: bir bilgisayardan başarısız oturum açma kaydı geldiğinde sunucu, aynı kaynak adresin son $W_2$
dakikada tüm bilgisayarlarda bıraktığı kayıtları sayar:

```math
\text{uyarı} \iff \left|\{\, h : \exists e \in E_h,\; e.\text{adres} = a \,\}\right| \ge m \;\wedge\; \sum_{h} \left|\{\, e \in E_h : e.\text{adres} = a \,\}\right| \ge n
```

Burada $E_h$, $h$ bilgisayarının penceredeki başarısız oturum açma kayıtlarıdır. Varsayılan değerler $m = 3$
bilgisayar ve $n = 6$ denemedir. Bilgisayar başına iki deneme hiçbir bilgisayarın kendi eşiğine yaklaşmaz, ancak
üç bilgisayarda aynı adresten görüldüğünde uyarı kritik önemle açılır. Uyarı anahtarı kaynak adresi içerir;
aynı adres için tek uyarı izlenir. Sorgu yalnızca kaynak adresi bilinen bir başarısız oturum açma kaydı
geldiğinde çalışır, olağan ölçüm isteklerine maliyet eklemez.

Kaynak adresini her denemede değiştiren (örneğin vekil ağı kullanan) bir saldırgan bu kuralın dışında kalır. **Hedef
alınan hesap** kuralı bu boşluğu aynı koşulu adres yerine hesap adına uygulayarak kapatır: bir hesap, adresler ne olursa
olsun, aynı pencerede en az $m$ bilgisayarda toplam $n$ kez başarısız denenirse uyarı yüksek önemle açılır ve kaç farklı
adresin kullanıldığını taşır. Hesap adları büyük ve küçük harf ayrımı yapılmadan karşılaştırılır. İki kural aynı anda
sağlanırsa yalnızca adres kuralı bildirilir. Hem adresi hem hesabı değiştiren bir saldırı iki kuralın da dışında kalır.

Aynı bölümdeki fikir iki kuralda daha kullanılır. **Yayılan tehdit** kuralı, zararlı süreç bulgusu (izleme
listesindeki süreç, sistem süreci taklidi, web kabuğu, belge uygulamasından başlatılan komut yorumlayıcısı, çift
uzantılı program) veren bir bilgisayarın raporunda aynı kural anahtarının başka kaç bilgisayarda etkin olduğunu
sorar; toplam eşiğe (varsayılan 3) ulaşırsa kritik uyarı açar. Sorgu yalnızca böyle bir bulgu veren bilgisayarın
raporunda çalışır, olağan raporların maliyetini değiştirmez. **Saldırı zinciri** kuralı tek bilgisayarın içinde
ilişkilendirme yapar: bilgisayarın yüksek ve kritik uyarılarının bağlı olduğu ATT&CK taktikleri sayılır ve en az
üç farklı taktik (örneğin kimlik bilgisi erişimi, savunmadan kaçınma ve etki) aynı anda etkinse uyarılar tek bir
olay olarak bildirilir. Düşük ve orta önemdeki uyarılar ile tekniği olmayan başarım uyarıları aşama sayılmaz; aksi
halde bakımı gecikmiş her bilgisayar zincir üretirdi. Kural, bulgular uygulandıktan sonra bellekteki etkin uyarı
listesinden hesaplanır ve ek sorgu gerektirmez; aşamalardan biri kapandığında kendiliğinden kapanır.

**Zamana yayılan iki kural.** Yayılan tehdit kuralı o anda etkin bulgulara bakar. İki davranış ise aynı anda değil, art
arda görülür. **Yayılan program** kuralı, bir bilgisayara yeni kurulan programın son 24 saatte başka kaç bilgisayara
kurulduğunu olay kaydından sayar; eşik (varsayılan 3) sağlanırsa orta önemde uyarı açar, çünkü kurumun kendi dağıtımı da
aynı izi bırakır (T1072). Güncellemeler sayılmaz. **Yayılan yönetici hesabı** kuralı aynı adlı yeni yönetici hesabını
arar ve kapatılmış uyarıları da sayar; saldırganın kalıcılık için açtığı hesap olabileceğinden kritik önemdedir
(T1136.001). İki sorgu da yalnızca kurulum veya yeni yönetici bildiren raporda çalışır.

**Filo geneli sorgular.** Kurallar bir bilgisayarın bir raporuna bakar; inceleme yapan kişi ise tersini sorar:
bu süreç başka nerede çalışıyor, bu port hangi bilgisayarlarda açık, birden çok bilgisayar hangi adrese bağlı.
`server/app/fleet.py` bu soruları her bilgisayarın son gönderdiği süreç, bağlantı ve güvenlik denetimi
kayıtlarından yanıtlar (`GET /api/fleet/...`): tek aramayla tüm filoda süreç, yol, kullanıcı, adres, port veya
süreç kimliği arama; dışa açık port envanteri; program başına bilgisayar sayısı (en az üç bilgisayar varken
yalnızca birinde görülen program "nadir" işaretlenir); uzak adresler ve onları paylaşan bilgisayarların çizgesi.
Rakamlardan oluşan bir arama terimi port veya süreç kimliğiyle tam eşleşmelidir; aksi halde "44" araması 443 ve
4444 portlarını da getirirdi. Ajanlar kaynak tüketimine göre öndeki süreçleri bildirdiğinden envanterde bir
programın bulunmaması o bilgisayarda çalışmadığını kanıtlamaz. Aynı modül filo riskinin zaman içindeki seyrini
uyarıların açılma ve kapanma zamanlarından yeniden hesaplar (ayrı bir geçmiş tablosu tutulmaz) ve uyarıların
incelemeye alınma ve kapatılma sürelerinin ortancasını verir; koşul ortadan kalktığı için sistemin kapattığı
uyarılar bu sürelere katılmaz, çünkü insanların ne kadar hızlı yanıt verdiğini göstermezler.

**İnceleme desteği.** Bir uyarının güvenilir olması için gerekçesinin görülebilmesi gerekir. `server/app/insights.py`
bir uyarı için kuralın baktığı ölçümü (örneğin `perf.cpu` için işlemci, `anomaly.upload` için gönderilen veri)
uyarıdan 30 dakika öncesinden başlayarak eşikle birlikte verir; durum ya da kayıt okuyan kurallarda ölçüm yoktur
ve bu açıkça belirtilir. Aynı aralıktaki olaylar, bilgisayardaki diğer uyarılar ve yöneticinin inceleme notları
uyarıyla birlikte gösterilir ve tek sayfalık yazdırılabilir olay raporuna dönüştürülür. Aynı modül üç soruyu daha
yanıtlar: hangi hesaplar ve adresler başarısız oturum açma üretiyor (bir adresin beş ve üzeri kullanıcı denemesi
parola püskürtme, aynı hesaba on ve üzeri deneme kaba kuvvet olarak işaretlenir); hangi kural ne sıklıkla
tetikleniyor ve uyarıları nasıl kapanıyor (en az beş kez açılıp yüzde seksen ve üzeri on dakika içinde
kendiliğinden kapanan kural "dalgalı" sayılır ve eşik ayarı için adaydır); bir bilgisayarda ne zaman ne oldu.
Sunucu ayrıca kendini ölçer: son 600 raporun işlenme süresinden ortanca ve yüzde 95 değerleri, dakikadaki rapor
sayısı, veritabanı boyutu ve ajanların son rapordan bu yana gecikmesi `GET /api/system/health` ile verilir.

### 4.9 Eğilim kuralları

z skoru bir ölçümü taban döneminin ortalamasıyla karşılaştırır. Yavaş ve düzenli bir artışta taban dönemi de
artışla birlikte kayar; sapma küçük kalır ve olay geç fark edilir (Bölüm 6.2, bellek sızıntısında ortanca
gecikme 265 saniye). Bu tür olaylarda bilgi düzeyde değil yöndedir. Eğilim kuralları son 120 dakikanın
ölçümlerine en küçük kareler yöntemiyle bir doğru uydurur:

```math
\hat{\beta} = \frac{\sum_i (t_i - \bar{t})(x_i - \bar{x})}{\sum_i (t_i - \bar{t})^2}, \qquad R^2 = \frac{\left(\sum_i (t_i - \bar{t})(x_i - \bar{x})\right)^2}{\sum_i (t_i - \bar{t})^2 \sum_i (x_i - \bar{x})^2}
```

Eşiğe kalan süre $T = (L - x_t) / \hat{\beta}$ olarak öngörülür ve uyarı şu koşulların tümü sağlandığında
üretilir: eğim pozitiftir, $R^2 \ge 0{,}8$ (ölçümler doğruya uyar), pencere boyunca artış anlamlı bir
büyüklüktedir (bellekte 5, diskte 1 puan) ve $T$ öngörü süresinden kısadır.

| Kural | Eşik $L$ | Öngörü süresi | Anlamı |
| --- | --- | --- | --- |
| Bellek eğilimi | Bellek uyarı eşiği (%90) | 60 dakika | Bellek sızıntısı: eşik aşılmadan önce uyarı |
| Disk eğilimi | %100 | 24 saat | Birim dolmadan önce uyarı (günlük dosyası büyümesi, fidye yazılımı, yedek birikmesi) |

$R^2$ koşulu, düz bir seviye etrafındaki gürültünün öngörü üretmesini engeller: gürültüde eğim işaret
değiştirir ve doğru, değişimin küçük bir bölümünü açıklar. Uydurma en çok 120 noktayla yapılır (geçmiş eşit
aralıklarla seyreltilir), maliyeti sabittir. En az 30 dakikalık geçmiş olmadan öngörü yapılmaz.

Sınırı: doğrusal model, basamak biçimindeki değişimleri (bir uygulamanın açılması) eğilim olarak yorumlayabilir.
Tek bir basamak için $R^2 = 3p(1-p)$ olur ($p$, basamağın penceredeki konumu); en büyük değeri pencerenin
ortasında 0,75'tir ve 0,8 koşulunun altında kalır. Yine de bu kural öngörüdür, kesinlik bildirmez; önem derecesi bu nedenle ortadır.

### 4.10 Kural kataloğu ve MITRE ATT&CK eşlemesi

Her kural ailesi `server/app/rules.py` dosyasında tanımlanır: başlığı, kategorisi, önem derecesi, kapanma
biçimi, bağlı olduğu ayarlar ve ilişkili MITRE ATT&CK teknikleri [11]. Katalog üç yerde kullanılır: panelin
Tespit Kuralları sayfası kuralları geçerli ayarları ve tetiklenme sayılarıyla listeler, her uyarı ilişkili
teknikleri taşır ve bir test, tespit motorunun ürettiği her kural anahtarının katalogda bulunduğunu denetler.

| Kural | Teknik |
| --- | --- |
| Başarısız oturum açma, hesap kilitlenmesi | T1110 Brute Force, T1110.003 Password Spraying |
| Dağıtık parola saldırısı | T1110.003 Password Spraying, T1110.004 Credential Stuffing |
| Hedef alınan hesap | T1110 Brute Force |
| Kopyalanmış ajan kimliği | T1078 Valid Accounts |
| Olağan dışı giden trafik | T1041 Exfiltration Over C2 Channel, T1048 Exfiltration Over Alternative Protocol |
| İşlemci anomalisi, yüksek işlemci kullanımı | T1496 Resource Hijacking |
| Şüpheli süreç | T1003 OS Credential Dumping, T1496 Resource Hijacking |
| Şüpheli porta bağlantı, yeni dinleme portu | T1571 Non-Standard Port |
| Riskli servis dinlemede | T1021 Remote Services, T1133 External Remote Services |
| Güvenlik duvarı kapalı | T1562.004 Disable or Modify System Firewall |
| Antivirüs kapalı | T1562.001 Disable or Modify Tools |
| Denetim günlüğü temizlendi | T1070.001 Clear Windows Event Logs |
| Denetim ilkesi değişti | T1562.002 Disable Windows Event Logging |
| Yeni servis, yeni hesap, grup üyeliği | T1543.003 Windows Service, T1136.001 Local Account, T1098 Account Manipulation |
| Yeni başlangıç öğesi | T1547 Boot or Logon Autostart Execution |
| Dosya bütünlüğü | T1565.001 Stored Data Manipulation |
| Harici depolama | T1091 Replication Through Removable Media, T1052 Exfiltration Over Physical Medium |
| Sistem süreci taklidi | T1036.005 Match Legitimate Resource Name or Location |
| İç ağ taraması, port taraması | T1046 Network Service Discovery, T1021 Remote Services |
| Komut yorumlayıcısından ağ bağlantısı | T1059 Command and Scripting Interpreter |
| Kullanıcı Hesabı Denetimi kapalı | T1548.002 Bypass User Account Control |
| Geçici dizinden başlangıç öğesi | T1547.001 Registry Run Keys / Startup Folder |
| Toplu dosya değişikliği | T1486 Data Encrypted for Impact, T1485 Data Destruction |
| Hesap silme | T1531 Account Access Removal |
| Yönetici yetkisiyle hassas komut | T1548.003 Sudo and Sudo Caching |
| Yeniden başlatma | T1529 System Shutdown/Reboot |
| Ekran kartı sıcaklığı | T1496 Resource Hijacking |
| Belge uygulamasından komut yorumlayıcısı | T1204.002 Malicious File, T1059 Command and Scripting Interpreter |
| Web kabuğu | T1505.003 Web Shell |
| Çift uzantılı program | T1036.007 Double File Extension |
| Gizli dosyadan çalışan süreç | T1564.001 Hidden Files and Directories |
| Uzaktan erişim aracı | T1219 Remote Access Tools |
| Geçici dizinden internete bağlantı | T1105 Ingress Tool Transfer, T1071 Application Layer Protocol |
| İnternete SMB bağlantısı | T1187 Forced Authentication, T1048 Exfiltration Over Alternative Protocol |
| İnternetten uzaktan erişim oturumu | T1133 External Remote Services |
| Komut yorumlayıcısı port dinliyor | T1059 Command and Scripting Interpreter |
| Engelli adrese bağlantı | T1071 Application Layer Protocol |
| Kripto para madenciliği, yayılan tehdit | T1496 Resource Hijacking, T1021 Remote Services |
| Gösterge listesiyle eşleşme | T1071 Application Layer Protocol |
| Yayılan program | T1072 Software Deployment Tools |
| Yayılan yönetici hesabı | T1136.001 Local Account |

Her teknik bir taktiğe (saldırı aşamasına) bağlanır; alt teknikler üst tekniğin taktiğini alır, birden çok
taktiğe hizmet eden teknik, onu anan kuralın konusu olan taktiğin altında gösterilir. Panelin ATT&CK Matrisi
sayfası (`GET /api/mitre`) on bir taktiği sütun, teknikleri hücre olarak dizer ve her hücreyi bağlı kuralların
etkin veya son 30 günlük uyarı sayısına göre renklendirir. Aynı eşleme saldırı zinciri kuralının (Bölüm 4.8)
girdisidir. Bir test, katalogdaki her tekniğin bir taktiği olduğunu denetler.

Eşleme bir kanıt değil, bir yorum yardımcısıdır: bir kuralın tetiklenmesi tekniğin kullanıldığını göstermez,
yöneticiye bulgunun hangi saldırı davranışıyla ilişkili olabileceğini söyler. Başarım ve bakım kurallarının
(disk doluluğu, güncelleme yaşı) karşılığı yoktur ve boş bırakılmıştır.

### 4.11 İşlem kaydının bütünlüğü: özet zinciri

İşlem kaydı, bir olay incelemesinde "kim, neyi, ne zaman değiştirdi" sorusunun yanıtıdır; değeri, sonradan
değiştirilmediğinin gösterilebilmesine bağlıdır. Kayıtlar bu nedenle bir özet zinciri oluşturur [14, 15]. $i$.
kaydın içeriği $c_i$ (zaman, kullanıcı, işlem, hedef, ayrıntılar, adres) olmak üzere her kayıt

```math
h_i = \mathrm{SHA\text{-}256}\left(h_{i-1} \,\Vert\, c_i\right), \qquad h_0 = \varnothing
```

özetini ve kendinden önceki kaydın özetini taşır. Bir kaydın içeriği değiştirilirse o kaydın özeti artık
tutmaz; aradan bir kayıt silinir veya araya bir kayıt eklenirse sonraki kaydın taşıdığı önceki özet zincirle
uyuşmaz. Doğrulama zinciri baştan sona yeniden hesaplar ve uymayan ilk kaydı nedeniyle birlikte bildirir
(`GET /api/audit/verify`, panelde İşlem Kaydı ekranındaki "Bütünlüğü doğrula" düğmesi); maliyeti kayıt
sayısıyla doğrusaldır.

Gerçekleştirmede iki ayrıntı belirleyicidir. Birincisi sıralamadır: iki işlem aynı anda kayıt eklerse ikisi de
aynı kaydı öncül alabilir ve zincir çatallanır. Kayıt ekleyen her işlem, işlem süresince geçerli bir
PostgreSQL danışma kilidi alır; öncül bu kilit altında okunur. Kayıt, tanımladığı değişiklikle aynı veritabanı
işleminde yazıldığı için değişiklik geri alınırsa kayıt da zincire girmez. İkincisi içeriğin tek biçimli
yazılmasıdır: özet, alanların sıralı anahtarlarla ve sabit ayraçlarla yazılmış JSON biçimi üzerinden hesaplanır.
PostgreSQL JSON sayılarını ondalık olarak sakladığı için kesirsiz bir kayan noktalı sayı tamsayı olarak geri
okunabilir; bu tür sayılar iki tarafta da tamsayı olarak yazılır, aksi halde hiç değiştirilmemiş bir kayıt
doğrulamadan geçemezdi.

Yöntemin güvencesi sınırlıdır ve açıkça belirtilmelidir. Zincir gizli bir anahtar kullanmaz: tabloya yazabilen
biri tek bir kaydı değiştirirse yakalanır, ancak değiştirdiği kayıttan sonraki bütün özetleri yeniden hesaplarsa
tutarlı bir zincir elde eder. Zincirin sonundan kayıt silmek de geriye kısa ama tutarlı bir zincir bırakır. Bu
iki durum yalnızca en yeni özetin, veritabanı yöneticisinin yazamadığı bir yerde saklanmasıyla kapanır;
doğrulama yanıtı bu nedenle en yeni özeti de verir. Panel bunu bir **mühür** dosyasına dönüştürür
(`POST /api/audit/seal`): dosya son kaydın numarasını, kayıt sayısını ve son özeti taşır, indirilip sunucunun dışında
saklanır. Karşılaştırma (`POST /api/audit/seal/verify`) mühürlenen kaydın yerinde olup olmadığını, özetinin aynı kalıp
kalmadığını, ondan önceki kayıt sayısını ve zincirin bütünlüğünü denetler. Böylece baştan yazılan veya sondan kısaltılan
bir kayıt, mührün alındığı ana kadarki bölüm için saptanır; mühürden sonra eklenen kayıtlar kapsam dışındadır.
Bu yöntemin zayıf yanı, birinin mührü almayı hatırlamasını gerektirmesiydi. Sunucu artık seçilen saatte kendisi bir mühür
alır ve webhook, e-posta (dosya eki olarak) ve syslog kanallarına gönderir (`server/app/upkeep.py`). İleti sunucunun
dışında kaldığı için, tabloyu sonradan yeniden yazan biri gönderilmiş mühürleri değiştiremez.
Zincirden önce yazılmış kayıtlar özet taşımaz; doğrulama
bunları sayar ve denetlemediğini bildirir.

### 4.12 Uyarıdan sonrası: öncelik, yükseltme ve eşik önerisi

**Öncelik.** Risk puanı bir bilgisayarda ne olduğunu, varlık kaydındaki kritiklik ise o bilgisayara ne kadar çok şeyin
bağlı olduğunu söyler. Önce hangisine bakılacağı ikisinin çarpımıdır:

```math
P = \min(100,\; R \cdot w), \qquad w \in \{0{,}5;\ 1;\ 1{,}5;\ 2\}
```

Burada $R$ risk puanı, $w$ düşük, normal, yüksek ve kritik düzeylerin ağırlığıdır. Ağırlıklar ölçümle değil, sıralamanın
anlaşılır kalması için seçilmiştir. Çarpım, uyarısı olmayan kritik bir sunucuyu listenin başına taşımaz.

**Kopyalanmış ajan kimliği.** Bir disk görüntüsü veya ajanın durum dosyası çoğaltılırsa iki bilgisayar tek kayıtta karışır.
Her rapordaki çalışma süresinden bilgisayarın açılış anı bulunur. Gerçek bir yeniden başlatmada açılış anı bir kez ileri
gider ve orada kalır. İki bilgisayar aynı kimliği kullanıyorsa açılış anı iki değer arasında gidip gelir. Kural, son bir
saatte görülen yeniden başlatmadan sonra eski açılış anına (120 saniye payla) dönülmesini arar; tek bir yeniden
başlatmada uyarı üretmez.

**Yükseltme ve sessiz saatler.** Sessiz saatlerde açılan uyarılar kişilerin okuduğu kanallarda (webhook, e-posta)
bekletilir ve bitişte tek özet gönderilir; kritik uyarılar ve syslog kanalı beklemez. Süresinde incelemeye alınmayan uyarı bir
kez daha bildirilir; bildirim anı uyarının üzerine yazıldığı için sunucu yeniden başlasa da yinelenmez. Bakımdaki
bilgisayarlar yükseltilmez.

**Toplu kesinti.** Bir ağ anahtarı arızalandığında çok sayıda bilgisayar aynı denetimde susar. En az üç bilgisayar ve
filonun dörtte biri birlikte kaybolursa kişilere tek ileti gönderilir; her bilgisayarın uyarısı yine açılır ve syslog
kanalına ayrı ayrı iletilir. Engellenmiş ajanların suskunluğu uyarı üretmez.

**Nöbet.** Nöbetçi saklanmaz, hesaplanır: başlangıç gününden bu yana geçen gün, nöbet süresine bölünür ve kalan listedeki
kişiyi verir. Gün devir saatinde başlar. Yeni ve sahipsiz ciddi uyarılar ile kendiliğinden açılan vakalar nöbetçiye
atanır; hesap silinmiş veya yetkisi alınmışsa atama yapılmaz.

**Saat dilimi.** Zamanlanan işler adlı bir dilimde tanımlanabilir. Bir bakım penceresinin başlangıcı yerel saatle, süresi
ise UTC üzerinde hesaplanır; saatlerin ileri alındığı gece iki saatlik plan yine iki saat sürer. iCalendar çıktısı aynı
dilimi `VTIMEZONE` tanımıyla taşır.

**Eşik önerisi.** Sabit eşiklerin (işlemci, bellek, disk, takas alanı, sıcaklık) uygunluğu iki kaynaktan değerlendirilir:
son yedi günün ölçümlerinde en yoğun bilgisayarın %99 düzeyi $q$ ve kapatılan uyarılara yazılan nedenler. En az üç
değerlendirmenin yarısı veya fazlası gerçek tehdit değilse eşik $\lceil q \rceil + 2$ değerine yükseltilmesi önerilir; eşik
zaten bu düzeyin üzerindeyse sorun genel eşikte değildir ve etikete özel profil önerilir. Hiç uyarı üretmeyen ve
ölçümlerin 25 puandan fazla üzerinde kalan eşik için $q$ ile eşiğin ortası önerilir. Öneri hiçbir zaman kendiliğinden
uygulanmaz: yanlış alarmı azaltan her değişiklik bir olayın kaçırılma olasılığını artırır, bu karar yöneticinindir.

**Delil özeti.** Vakaya eklenen dosyanın SHA-256 özeti tarayıcıda, dosya 4 MB'lık parçalarla okunarak hesaplanır.
Tarayıcının kendi özet işlevi yalnızca HTTPS sayfalarında bulunduğu ve dosyayı bütünüyle belleğe istediği için özet
fonksiyonu projede yazılmış, sonuçları Node.js'in kendi SHA-256 işleviyle farklı uzunluk ve bölünmelerde
karşılaştırılmıştır. Kayıt değiştirilemez ve silinemez; aynı özet işlem kaydı zincirine de girer.

### 4.13 Bilgi erişimi ve metin analitiği

Olay kayıtları yarı yapılandırılmış kısa metinlerdir. Önceki sürümlerde paneldeki arama yalnızca yazılan dizeyi içeren
kayıtları zaman sırasıyla getiriyordu: sözcüklerin sırası değiştiğinde, eş anlamlısı kullanıldığında veya sorgu Türkçe,
kayıt İngilizce olduğunda sonuç boş kalıyordu. Sürüm 1.5 bu aramanın yanına üç yöntem ekler. Hepsi üçüncü taraf kütüphane
kullanılmadan yazılmış saf fonksiyonlardır (`server/app/textsearch.py`, `server/app/logpatterns.py`).

**Metin çözümleme.** Metin küçük harfe çevrilir ve işaretli harfler sadeleştirilir; böylece "BAŞARISIZ", "başarısız" ve
"basarisiz" aynı terimdir ve Türkçedeki İ/ı ayrımı eşleşmeyi bozmaz. Adres, yol ve servis adları bütün olarak, ayrıca
parçalarıyla dizine girer: `sshd.service` hem kendisi hem `sshd` ile bulunur, IP adresi parçalanmaz. İki dilin etkisiz
sözcükleri atılır, sözcüklerden en çok iki çekim eki çıkarılır. Rakam içeren sözcüklerin eki çıkarılmaz; bunlar addır.

**Ters dizin.** Her terim için geçtiği belgelerin ve sıklıkların listesi tutulur. Bir sorgu yalnızca kendi terimlerinin
listelerini okur; maliyeti derlemin değil, eşleşen kayıtların büyüklüğüyle artar. Metni aynı olan kayıtlar tek belgedir:
bin kez yinelenen bir ileti sonuç listesini doldurmaz ve terim ağırlıklarını bozmaz. Dizin, süzgece uyan en yeni 20.000
kayıttan bellekte kurulur ve yeni kayıt gelince yenilenir.

**Sıralama: BM25.** $N$ belge, $n_t$ terimi içeren belge sayısı, $f_{t,d}$ terimin belgedeki sıklığı, $|d|$ belgenin
uzunluğu ve $\bar{d}$ ortalama uzunluk olmak üzere [21, 22]:

```math
\mathrm{idf}(t) = \ln\left(1 + \frac{N - n_t + 0.5}{n_t + 0.5}\right)
```

```math
\mathrm{BM25}(q, d) = \sum_{t \in q} \mathrm{idf}(t)\,\frac{f_{t,d}\,(k_1 + 1)}{f_{t,d} + k_1\left(1 - b + b\,|d| / \bar{d}\right)}
```

Az belgede geçen terim çok bilgi taşır. $k_1$ sıklığın etkisini doyurur: bir sözcüğün onuncu kez geçmesi ikinci kez
geçmesi kadar şey söylemez. $b$ uzun belgenin yalnızca uzun olduğu için öne çıkmasını önler. Yaygın değerler olan
$k_1 = 1.2$ ve $b = 0.75$ kullanılır.

**Eş anlamlılarla genişletme.** İşletim sistemi iletileri çoğunlukla İngilizce, ajanın kendi iletileri Türkçedir. Güvenlik
günlüklerinde aynı anlama gelen sözcükler iki dilde 46 grupta toplanmıştır ("parola, şifre, password, passwd"). Sorgudaki
terim $t$ için, $S(t)$ eş anlamlıları olmak üzere katkı

```math
s(t, d) = \max\left(\mathrm{bm25}(t, d),\; w \max_{u \in S(t)} \mathrm{bm25}(u, d)\right), \qquad w = 0.5
```

olarak alınır. Toplam yerine en büyük değerin seçilmesi, çok üyeli bir grubun sorgunun diğer sözcüklerini bastırmasını önler.
Panel her sonucun altında hangi sorgu sözcüklerinin eşleştiğini gösterir.

**Benzer kayıtlar: TF-IDF ve kosinüs.** Bir kayda benzeyenler vektör uzayı modeliyle bulunur [23]:

```math
w_{t,d} = (1 + \ln f_{t,d})\,\ln\frac{1 + N}{1 + n_t}, \qquad
\cos(d, e) = \frac{\sum_t w_{t,d}\,w_{t,e}}{\lVert w_d \rVert\,\lVert w_e \rVert}
```

Kosinüs uzunluktan bağımsızdır ve 0 ile 1 arasındadır; bu nedenle panelde yüzde olarak gösterilebilir. BM25 puanı ise yalnızca
aynı sorgunun sonuçlarını karşılaştırmaya yarar ve yüzde olarak verilmez.

**Kalıp çıkarma.** Aynı yazdırma deyiminden çıkan iletiler yalnızca değişken yerlerinde ayrılır. Drain yönteminden [24]
yararlanılır: IP adresi, yol, GUID gibi biçimi bilinen parçalar ve rakam içeren sözcükler `<*>` ile maskelenir, iletiler sözcük
sayısına ve ilk sözcüğüne göre bölünür, ileti kendi bölümünde sabit sözcüklerinin en az yarısı eşleşen en benzer kalıba katılır,
yoksa yeni kalıp açar. Tek geçiş yeterlidir. Kalıbın nadirliği bilgi kuramındaki öz bilgiyle ölçülür:

```math
I(p) = -\log_2 \frac{n_p}{N}
```

Binlerce olağan satırın arasında bir kez görülen "denetim günlüğü temizlendi" iletisi bu sıralamada en üste çıkar. Bu, elle yazılmış
bir kural gerektirmeyen, gözetimsiz bir anomali işaretidir; tek başına uyarı üretmez, incelemeyi yönlendirir.

## 5. Gerçekleştirme

### 5.1 Kod düzeni

```
run.py                  Ana çalıştırma betiği
agent/sentinel_agent/   Ajan: zamanlama döngüsü, HTTP istemcisi, toplayıcılar (collectors/)
server/app/             Sunucu: API yönlendiricileri (api/), tespit motoru, modeller, log aktarımı
server/tests/           Tespit motoru birim testleri ve API uçtan uca testleri
agent/tests/            Günlük toplayıcı testleri
web/src/                Yönetim paneli: sayfalar, bileşenler, API istemcisi
experiments/            Deney betikleri, gerçek veri doğrulaması, sonuç dosyaları
tools/                  Ekran görüntüsü ve PDF rapor araçları
deploy/                 Grafana ve Kibana hazır yapılandırmaları
```

### 5.2 Tasarım kararları

- **Saf tespit fonksiyonları.** Kurallar girdi olarak sözlük ve liste alır; ağ veya veritabanı bağımlılığı
  yoktur. Aynı fonksiyonlar sunucuda, birim testlerinde ve deneylerde kullanılır.
- **Toplayıcı başına modül.** Her toplayıcı ayrı bir dosyadadır ve işletim sistemine özgü kodu kendi içinde
  ayırır. İşletim sistemi çıktısını ajan olayına çeviren fonksiyonlar (örneğin `normalize_windows`) komut
  çalıştırmadan, örnek kayıtlarla sınanır.
- **Arızaya dayanıklılık.** Elasticsearch erişilemezse belgeler sınırlı bir kuyrukta bekletilir ve veri kabulü
  sürer. Ajan, sunucu yanıt vermediğinde olayları saklar ve kesinti boyunca diskteki kuyruğu güncel tutar
  (Bölüm 6.7).
- **Sınırda onarım.** Ajan, denetlenmeyen bir bilgisayarda çalışır ve işletim sisteminin verdiğini iletir:
  süreç adları, günlük kayıtları, aygıt etiketleri. Bu veri PostgreSQL'in saklayamadığı karakterler (NUL),
  hiçbir sütuna sığmayan değerler (sonsuz, tanımsız veya 32 biti aşan sayılar) ve beklenenden farklı türde
  alanlar içerebilir. Sunucu böyle bir raporu reddetmez; bozuk alanı onarır, kalanını işler
  (`server/app/sanitize.py`). Gerekçe ajanın davranışıdır: reddedilen rapor bir sonraki döngüde yeniden
  gönderilir ve aynı kayıt o bilgisayarın sonraki bütün raporlarını da tıkar. Onarım tek noktada, istek
  gövdesi doğrulanmadan önce yapılır; tespit kuralları ve veritabanı katmanı yalnızca onarılmış veriyi görür.
  Rapor yeniden kodlanarak (C ile yazılmış kodlayıcıyla) taranır ve onarım geçişi yalnızca gerektiğinde
  çalışır; raporların neredeyse tamamı temiz olduğu için olağan yolun maliyeti düşüktür (Bölüm 6.5).
- **Ajanda hata sınıflandırması.** Ajan, gönderilemeyen bir raporun neden gönderilemediğine göre davranır.
  Sunucuya ulaşılamadıysa veya sunucu hata verdiyse rapor saklanır ve artan aralıklarla yeniden denenir.
  Sunucu içeriği reddettiyse (HTTP 400, 413, 422) aynı içerik her seferinde reddedileceği için o rapor
  bırakılır ve döngü yeni veriyle sürer. Anahtar geçersizse (401) ajan yeniden kaydolur.
- **Yinelenen teslimin etkisiz kılınması.** Ajan bir raporun sunucuya ulaşıp ulaşmadığını yalnızca yanıttan
  öğrenir. Sunucu raporu işledikten sonra yanıt yolda kaybolursa ajan aynı olayları yeniden gönderir; ağ
  üzerinde bunu önlemenin yolu yoktur. Bu nedenle teslim en az bir kez yapılır, yinelenme ise alıcıda
  ayıklanır. Ajan her olaya toplandığı anda rastgele bir kimlik (UUID) verir; kimlik yeniden denemelerde,
  diskteki kuyrukta ve ajanın yeniden başlatılmasında olayla birlikte kalır. Sunucu, gelen kimlikleri o
  bilgisayarın saklanmış olaylarıyla tek sorguda karşılaştırır ve daha önce saklanmış olanları atlar: olay
  ikinci kez yazılmaz, ürettiği uyarı ikinci kez sayılmaz, oturum açma sayacı ikinci kez artmaz. Aynı
  bilgisayarın eşzamanlı iki raporu (ilk deneme sürerken gelen ikinci deneme) sırayla işlenir: rapor işlenirken
  bilgisayarın satırı yazıldığı için ikinci istek birincinin tamamlanmasını bekler ve onun sakladıklarını görür.
  Veritabanındaki iki tekil dizin (bilgisayar ve olay kimliği; bilgisayar ve etkin uyarının kural anahtarı) bu
  düzenin son güvencesidir. Sonuç, en az bir kez teslimin üzerine kurulan tam bir kez işlemedir; etkisi Bölüm
  6.7'de ölçülmüştür. Aynı ilke Elasticsearch aktarımında da uygulanır: her belgenin kimliği ve dizini kuyruğa
  alındığı anda belirlenir, yanıtı alınamayan bir toplu istek yeniden gönderildiğinde belgeler ikinci kez
  eklenmez, ilk kopyanın üzerine yazılır.
- **Şemanın yerinde güncellenmesi.** Sunucu açılışta eksik tabloları oluşturur; var olan bir tabloya sonradan
  eklenen sütun ve dizinleri de ekler (`server/app/schema.py`). İşlem yalnızca ekleme yapar (boş bırakılabilen
  sütun, dizin), yinelenerek çalıştırılabilir ve tekil bir dizinden önce o dizine aykırı eski kayıtları
  düzeltir. Böylece eski sürümün veritabanı üzerinde yeni sürüm, veri silinmeden çalışır.
- **Günlük taramasında boşluk bırakmama.** Ajan işletim sistemi günlüğünü, son tam taramanın bittiği andan
  başlayarak okur. Günlük okunamadığında (komut zaman aşımına uğradığında veya hata verdiğinde) bu an
  ilerletilmez; sonraki tarama aynı aralığı yeniden okur. Okunamayan tarama ile kayıt bulunmayan tarama
  birbirinden ayırt edilir. Örtüşen aralıkların iki kez getirdiği kayıtlar ajan tarafında ayıklanır; aralık
  bir saatle sınırlıdır.
- **Yapılandırılabilirlik.** Tüm eşikler ve izleme listeleri panelden değiştirilebilir; değerler tür ve aralık
  denetiminden geçirilir ve bir sonraki değerlendirmede geçerli olur.
- **Tek komutla çalıştırma.** `run.py` ortam dosyasını hazırlar, PostgreSQL'i bulur veya `pip` ile gelen
  gömülü sunucuyu başlatır, sunucuyu, paneli ve ajanı çalıştırır. Tüm yollar betiğin bulunduğu dizine göre çözülür.

### 5.3 Testler

| Kapsam | Dosya | İçerik |
| --- | --- | --- |
| Kayan pencere | `server/tests/test_series.py` | Artımlı istatistiğin baştan hesapla eşdeğerliği: uzun diziler, büyük ve az değişen değerler, sabit dizi, pencereden çıkış, kuralların iki biçimden aynı bulguyu üretmesi |
| Geçmiş önbelleği | `server/tests/test_history.py` | Bellekteki pencerenin veritabanıyla tutarlılığı: başka sürecin yazdığı ölçümler, reddedilen rapor, silinen bilgisayar, kapasite sınırı, eski verinin silinmesi |
| Tespit motoru | `server/tests/test_detection.py` | Eşik, anomali, eğilim, süreç, ağ, güvenlik ve günlük kuralları; kural kataloğu, susturma, webhook, ölçüm biçimi |
| Girdi onarımı | `server/tests/test_sanitize.py` | Onarım fonksiyonları; bozuk ajan raporlarının (NUL karakteri, sonlu olmayan sayı, yanlış türde alan, sütundan uzun metin) API üzerinden kabul edilmesi; oturum açma sıkılaştırması, örnek gizli değer denetimi |
| Teslim | `server/tests/test_delivery.py` | Yinelenen ve eşzamanlı raporlar: olayın ve uyarının bir kez saklanması; çevrimdışı denetimi ile raporun çakışması; eski sürüm veritabanının güncellenmesi |
| Otomasyon | `server/tests/test_automation.py` | Özel kurallar ve geçmişte deneme, gösterge eşleştirme ve tarama, eşik profilleri, bakım planı, yedek alma ve geri yükleme |
| Yönetişim | `server/tests/test_governance.py` | Müdahale hedefleri, kapanış nedeni ve kural isabeti, vaka görevleri, uyumluluk, yönetici özeti, saklama, bildirim ve günlük özet, yazılım envanteri |
| Erişim | `server/tests/test_access.py` | İki adımlı doğrulama (RFC 6238 örnekleri, kodun bir kez kullanılması, kurtarma kodları), API anahtarları, giriş geçmişi |
| Yazılım ilkesi, dışa aktarma, gizlilik | `server/tests/test_assurance.py` | Yasak program ve sürüm karşılaştırması, CycloneDX, STIX, Navigator ve iCalendar çıktıları, e-posta gönderimi, işlem kaydı mührü, parola ilkesi, zorunlu ikinci adım, veri kopyası ve anonimleştirme, veritabanı yedeği ve geri yükleme |
| Varlıklar ve inceleme | `server/tests/test_estate.py` | Varlık kaydı ve öncelik, gruplar, sessiz bilgisayarların silinmesi, önceki uyarılar, müdahale eğilimi, eşik önerileri, üç yeni kural, delil kaydı ve vaka belgesi |
| Uyarı sonrası ve bakım | `server/tests/test_stewardship.py` | Webhook imzası, syslog satırı ve iki taşıma, sessiz saatler, yükseltme, kendiliğinden vaka, otomatik yedek ve mühür, ağ kısıtlaması |
| Güven | `server/tests/test_trust.py` | Oturumların sonlandırılması, süreli kayıt anahtarları, ajan engelleme ve anahtar yenileme, iki yayılma kuralı, toplu kesinti, kurulum denetimi, destek dosyasının kişisel veri içermemesi |
| Ekip çalışması | `server/tests/test_teamwork.py` | Yaz saati geçişleri, nöbet, haftalık rapor, duyuru, gruplu uyarılar, vaka birleştirme ve değerlendirme, bilgisayar günlüğü, olağan gün, TLS üzerinden syslog ve sertifika denetimi |
| Lisanslar | `tests/test_licenses.py` | Panele derlenen her paketin lisans metninin dağıtımda bulunması; sürüm ve lisans bildiriminin her dosyada aynı olması |
| API | `server/tests/test_api.py` | Oturum ve yetki, ajan protokolü, uyarı yaşam döngüsü, bilgisayarlar arası ilişkilendirme, susturma, işlem kaydı ve özet zinciri (değiştirilen, silinen ve zincir dışı eklenen kaydın saptanması, eşzamanlı yazımda tek zincir), ölçüm uç noktası, güvenlik başlıkları, boyut sınırı |
| Ajan | `agent/tests/test_logs.py` | Windows, journald ve macOS kayıtlarının sınıflandırılması, tekrar ayıklama |
| Ajan | `agent/tests/test_agent_core.py` | Yapılandırma doğrulaması, olayların diskte saklanması |
| Ajan | `agent/tests/test_reporting.py` | Kayıt, raporlama döngüsü, ulaşılamayan sunucu, reddedilen rapor, geçersiz anahtar, yeniden deneme aralığı, kesintide disk kuyruğu, tanılama kipi |
| Ajan | `agent/tests/test_client.py` | HTTP istemcisi, yerel ağ arayüzünde çalışan gerçek bir HTTP sunucusuna karşı: hata durumları, JSON olmayan yanıt, kesilen bağlantı |
| Ajan | `agent/tests/test_doctor.py` | Bağlantı denetiminin her adımı, gerçek bir HTTP sunucusuna karşı |
| Ajan | `agent/tests/test_collectors.py` | Dosya bütünlüğü (gerçek dosyalarla), harici depolama, durum dosyaları; ölçüm, süreç, bağlantı ve güvenlik toplayıcılarının testin çalıştığı bilgisayardaki çıktısı |
| Panel sunumu | `server/tests/test_web.py` | Tek sayfa uygulaması yönlendirmesi, dizin dışına erişimin engellenmesi |
| Panel metinleri | `tests/test_labels.py` | İşlem kaydına yazılan her işlemin panelde Türkçe adının bulunması |
| Metin araması | `server/tests/test_search.py` | Türkçe harfler ve kökler, BM25'in formülle karşılaştırılması, eş anlam ağırlığı, kosinüsün sınırları, kalıplar; API'de iki dilli arama, benzer kayıtlar, nadirlik sırası |
| Çalıştırma betiği | `tests/test_run.py` | Ortam dosyasının oluşturulması ve okunması, veritabanı denetimi, gömülü PostgreSQL'in kurulumsuz çalışması ve verisini koruması |
| Web paneli | `web/tests/*.test.ts` | Tarih, sayı, boyut ve süre biçimleri; risk düzeyi sınırları; istek sarmalayıcısının oturum anahtarı, hata iletisi ve oturum sonu davranışı; SHA-256 özetinin parçalı hesabı |

API testleri gerçek bir PostgreSQL veritabanı üzerinde çalışır; kurulu bir sunucu yoksa gömülü olanı başlatılır. Toplam 641
test vardır ve tamamı geçmektedir; testler sunucu ve ajan kodundaki deyimlerin yaklaşık %95'ini çalıştırır
(sunucuda %95'in üzerinde; ajanda kalan bölüm, testin çalıştığı işletim sistemine ait olmayan dallardır). Ajan
testlerinde yalnızca sunucu bir kayıt nesnesiyle değiştirilir; toplayıcılar gerçektir ve testin çalıştığı
bilgisayarı okur. Kod, `ruff` ile biçim ve olası hata denetiminden, `mypy` ile tip denetiminden geçirilir. Depoya
gönderilen her değişiklikte GitHub Actions üzerinde Python 3.11, 3.12 ve 3.13 ile bu denetimler, testler (kapsam
%80'in altına düşerse başarısız sayılır), kısa bir tespit deneyi ve kısa bir yük testi çalıştırılır; web panelinin
testleri (68 test, ek bağımlılık olmadan Node.js'in kendi test çalıştırıcısıyla) yürütülür ve panel derlenir. Ajanın testleri ve tanılama kipi
(`python -m sentinel_agent --once`) Linux, Windows ve macOS çalıştırıcılarında ayrı ayrı yürütülür; böylece
toplayıcılar her gönderimde üç işletim sisteminde gerçekten çalıştırılır (`.github/workflows/ci.yml`).

### 5.4 Kurulumun doğrulanması

| Doğrulama | Yöntem | Sonuç |
| --- | --- | --- |
| Klonla ve çalıştır | Yalnızca depoya giren dosyalar temiz Python 3.11 ve 3.12 kapsayıcılarına kopyalanmış, README adımları baştan uygulanmıştır | Kurulum, testler ve `python run.py` başarılı; kapsayıcıyı izleyen ajan çevrimiçi |
| PostgreSQL ve Docker bulunmayan ortam | README adımları GitHub Actions üzerinde Linux, Windows ve macOS çalıştırıcılarında uygulanmış, `tools/smoke_run.py` ile panele girilmiş ve ajan verisi beklenmiştir | Python 3.11, 3.12, 3.13 ve 3.14 ile başarılı; `run.py` gömülü PostgreSQL'i kullanmıştır |
| Ajanın üç işletim sisteminde çalışması | `python -m sentinel_agent --once` GitHub Actions üzerinde Linux, Windows Server 2025 ve macOS çalıştırıcılarında yürütülmüştür | Üçünde de tüm toplayıcılar hatasız; Windows'ta 141 süreç, 67 dinleme noktası, güvenlik duvarı ve Microsoft Defender durumu okunmuştur |
| Docker Compose yığını | `python run.py --docker` ile altı servis başlatılmış, geliştirme bilgisayarını izleyen ajanla çalıştırılmıştır | Kibana veri görünümleri ve Grafana veri kaynakları kendiliğinden oluşmuş; ajanın ölçümleri PostgreSQL'e ve Elasticsearch'e ulaşmış |

Bu doğrulama sırasında sunucu kapsayıcısının kısıtlı dosya izinleriyle derlendiğinde uygulama dosyalarını
okuyamadığı görülmüş ve Dockerfile düzeltilmiştir.

### 5.5 İşletim özellikleri

Bir izleme sisteminin günlük kullanımda işe yaraması, tespit kuralları kadar çevresindeki işleyişe bağlıdır:

| Özellik | Açıklama |
| --- | --- |
| Susturma | Bir kural, bir bilgisayarda veya tümünde, 1 saat ile 30 gün arasında bir süreyle susturulabilir. Süresiz susturma yoktur; süre dolunca kural yeniden etkinleşir. Bilinen bir durumun sürekli uyarı üretmesi, yöneticinin uyarıları okumayı bırakmasına yol açar |
| Risk dökümü | Risk puanını hangi uyarının kaç puanla oluşturduğu gösterilir; puan açıklanabilir olur |
| İşlem kaydı | Oturum açma, uyarı kapatma, eşik değişikliği (eski ve yeni değerle), kullanıcı ve bilgisayar işlemleri ile susturmalar kaydedilir. Kayıt, tanımladığı değişiklikle aynı veritabanı işleminde yazılır. Kayıtlar bir özet zinciri oluşturur; sonradan değiştirilen veya silinen kayıt panelden tek tıklamayla saptanır (Bölüm 4.11) |
| Bildirim kanalları | Webhook iletileri HMAC-SHA256 ile imzalanabilir [20]; uyarılar ayrıca RFC 5424 syslog satırı [19] içinde CEF biçiminde UDP, TCP veya TLS ile SIEM'e aktarılabilir; TLS'te alıcının sertifikası doğrulanır. Ajanın bildirdiği metin yeni satır veya alan başlatamaz. Yeni açılan uyarılar belirlenen önem derecesinden itibaren bir adrese ve SMTP ile e-posta alıcılarına gönderilir. Gönderim arka planda yapılır ve üç kez denenir; alıcının erişilemez olması veri kabulünü etkilemez |
| Kuruma uyarlama | Özel kurallar, gösterge listesi, etikete göre eşik profilleri ve tekrarlayan bakım planları panelden tanımlanır; bir kural kaydedilmeden önce saklanan olaylarda denenebilir. Bu ayarların tamamı tek dosyayla yedeklenir |
| Müdahale süreci | Her kural ailesinin müdahale kılavuzu vaka görevine dönüştürülebilir. Uyarı bir nedenle kapatılır; nedenlerden kural başına isabet oranı, zaman damgalarından müdahale hedeflerine uyum hesaplanır |
| Uyumluluk ve özet | CIS Controls v8 ve ISO/IEC 27001:2022 maddelerinden ajan verisiyle ölçülebilen 14 denetim ve önceki dönemle karşılaştırmalı yönetici özeti sunulur; belgelendirme yerine geçmez |
| Yazılım ilkesi | Yasak programlar ve en düşük sürümler tanımlanır; ilke değiştiğinde tüm filo hemen yeniden değerlendirilir, uyum sağlanınca uyarı kendiliğinden kapanır |
| Açık biçimlerle dışa aktarma | Yazılım listesi CycloneDX 1.6, göstergeler STIX 2.1, kural kapsamı ATT&CK Navigator katmanı, bakım planları iCalendar olarak verilir. Çıktılar bu biçimleri okuyan bağımsız kitaplıklarla doğrulanmıştır |
| Kişisel veri | Sistemin kişilerle ilgili ne sakladığı amacı ve süresiyle listelenir; bir kullanıcının verisi indirilebilir, ayrılan kullanıcının kayıtları anonimleştirilebilir. İşlem kaydı, bütünlüğü bozulmasın diye dışarıda tutulur |
| Yedekleme | Tüm veritabanı tek bir okuma işleminde, sunucu çalışırken yedeklenir; her tablonun SHA-256 özeti saklanır. Geri yükleme tek işlemdir: ya tamamı uygulanır ya da hiçbir şey değişmez |
| Günlük bakım | Sunucu seçilen saatte veritabanını yedekler, belirlenen sayıdan eskileri siler ve işlem kaydını mühürler. Yedek ayrı bir iş parçacığında alınır; başarısızlık bildirim kanallarına yazılır. Bir yedeğin tablo özetleri panelden denetlenebilir |
| Ağ kısıtlaması | Panel ve API anahtarları izin verilen adres ve ağlarla sınırlanabilir; ajanlar kapsam dışıdır. Yönetici kendi adresini dışarıda bırakan bir listeyi kaydedemez. Kapsayıcı kurulumunda Nginx istemcinin gönderdiği `X-Forwarded-For` başlığını kendi gördüğü adresle değiştirir; aksi halde kısıtlama sahte bir başlıkla aşılabilirdi |
| Hesap güvenliği | Parola ilkesi, yöneticilere zorunlu tutulabilen TOTP ile iki adımlı doğrulama, tek kullanımlık kurtarma kodları, süreli ve salt okunur API anahtarları, kullanıcının kendi giriş geçmişi |
| Kurulum denetimi | Sentinel kendi kurulumunu en çok 16 başlıkta denetler ve 0-100 arası puan verir; gerekli bir eksik, önerilen bir eksiğin üç katı düşürür. Destek dosyası sürüm, tablo boyutları ve ayarları içerir, bilgisayar ve kişi adı içermez |
| Olay sonrası | İki vaka birleştirilebilir; kapanan vaka için kök neden, etki ve iyileştirme yazılır ve vaka belgesine girer |
| Prometheus ölçümleri | Bilgisayar, uyarı ve istek sayıları, veri kabul süresi, ayıklanan yinelenen olaylar ve geçmiş penceresinin bellekten karşılanma sayısı `/api/metrics` adresinde sunulur; izleme sisteminin kendisi de izlenebilir |
| Güvenlik başlıkları | Her yanıta içerik güvenlik ilkesi ve ilgili başlıklar eklenir; yapılandırılan boyutu aşan istek gövdeleri okunmadan reddedilir |
| Olayların diskte saklanması | Ajan, sunucuya ulaşamadığında bekleyen olayları diske yazar ve kesinti sürdükçe yeni olayları da ekler; ajan veya bilgisayar yeniden başlasa da kayıtlar bağlantı kurulduğunda gönderilir. Dosya bölünmez biçimde ve yalnızca ajanın hesabına açık olarak yazılır |
| Yinelenen teslimin ayıklanması | Ajan her olaya bir kimlik verir; sunucu, yanıtı kaybolduğu için yeniden gönderilen olayları tanır ve ikinci kez saklamaz. Ayıklanan olay sayısı Prometheus ölçümlerinde yer alır |
| Şema güncellemesi | Sunucu açılışta eksik sütun ve dizinleri ekler; eski sürümün veritabanı veri silinmeden kullanılmaya devam eder |
| Girdi onarımı | Ajan raporundaki saklanamayan karakterler, sonlu olmayan sayılar ve yanlış türdeki alanlar sunucuya girerken onarılır; tek bir bozuk kayıt bir bilgisayarın raporlamasını durdurmaz |
| Örnek gizli değer uyarısı | İmza anahtarı, kayıt anahtarı veya yönetici parolası depodaki örnek değerde bırakılmışsa sunucu açılışta adını vererek uyarır |
| Tanılama | `python -m sentinel_agent --once` toplayıcıları bir kez çalıştırıp sonucu gösterir; `--doctor` sunucuya giden yolu adım adım denetler; `python run.py --check` kurulum ön koşullarını denetler |

Güvenlik başlıkları, boyut sınırı ve istek sayaçları tek bir ASGI ara katmanında toplanmıştır
(`server/app/middleware.py`); bu katman her ajan isteğinin önünde durduğu için genel amaçlı ara katman sınıfı
yerine doğrudan ASGI arayüzüyle yazılmıştır.

### 5.6 Arayüz

Yönetim paneli genel durum, bilgisayar listesi ve ayrıntısı, uyarılar, olay kayıtları, tespit kuralları,
raporlar ve ayarlar ekranlarının yanında inceleme (vakalar, tehdit avı, iz sürme, yazılım envanteri) ve yönetim
(otomasyon, müdahale hedefleri, uyumluluk, yönetici özeti) sayfalarından oluşur. Panelde yalnızca gerçek ajanların gönderdiği veriler görünür; sistemde
benzetilmiş bilgisayar veya örnek veri bulunmaz. Aşağıdaki ekran görüntüleri ise gizlilik nedeniyle ayrı bir
kurulumda, kurgusal bir filonun verileriyle alınmıştır: bilgisayar adları, adresler, kişiler ve olaylar uydurmadır.
Bölüm 6'daki ölçümlerin bu görüntülerle ilgisi yoktur. Panel açık ve koyu tema destekler ve WebSocket üzerinden kendiliğinden güncellenir.

![Genel durum ekranı](screenshots/genel-durum.png)

![Bilgisayar ayrıntısı](screenshots/bilgisayar-ayrinti.png)

![Uyarılar](screenshots/uyarilar.png)

![Tespit kuralları](screenshots/tespit-kurallari.png)

![Yazılım ilkesi](screenshots/yazilim-ilkesi.png)

![Varlık kaydı ve öncelik](screenshots/varliklar.png)

![Vaka görevleri ve deliller](screenshots/vaka-delilleri.png)

![Sessiz saatler, yükseltme ve syslog](screenshots/uyari-kurallari.png)

![ATT&CK matrisi](screenshots/attack-matrisi.png)

![İşlem kaydı ve mühür](screenshots/islem-kaydi.png)

![Kurulum denetimi](screenshots/kurulum-denetimi.png)

![Gruplu uyarılar](screenshots/gruplu-uyarilar.png)

![Nöbet çizelgesi ve vardiya devri](screenshots/nobet.png)

Grafana panosu ölçümleri PostgreSQL'den, Kibana olay kayıtlarını Elasticsearch'ten okur:

![Grafana panosu](screenshots/grafana.png)

## 6. Deneysel Çalışma

### 6.1 Yöntem

Değerlendirme iki tür kanıta dayanır. Birincisi gerçek veridir: ajanın gerçek toplayıcıları geliştirme
bilgisayarında çalıştırılmış, zamanı bilinen gerçek yükler oluşturulmuş ve kuralların bunları yakalayıp
yakalamadığı ölçülmüştür (Bölüm 6.6). İkincisi etiketli sentetik veridir. Bunun nedeni yöntemseldir: duyarlılık
ve yanlış alarm oranı gibi ölçütler yüzlerce olay ve yüzlerce bilgisayar-saat gerektirir, gerçek kurum verisi
ise etiketli değildir; bir ölçümün olağan mı yoksa bir olayın parçası mı olduğu bilinmez. Bu ölçek için
olayların konumunun kesin olarak bilindiği veri üretilmiştir (`experiments/synthetic.py`). Sentetik veri yalnızca
bu deney betiklerinde kullanılır; çalışan sistemde, panelde veya veritabanında yer almaz. Üreteçler, tespit yöntemini zorlayacak zararsız olayları bilinçli olarak içerir:

- İşlemci yükü: bilgisayara özgü ortalama, yavaş periyodik bileşen, öz ilişkili gürültü ve bir veya iki ölçüm
  süren ani zirveler (uygulama başlatma).
- Giden ağ trafiği: ağır kuyruklu (log-normal) dağılım ve bir ile üç ölçüm süren, olağan düzeyin 5 ile 20 katına
  çıkan meşru patlamalar (dosya yükleme, bulut eşitleme).
- Bellek ve süreç sayısı: ortalamaya dönen yavaş salınım ve ölçüm gürültüsü.

Bu tabanın üzerine dört tür olay eklenmiştir: 1 ile 3 dakika süren ek işlemci yükü (35 ile 60 puan), 30 ile 120
saniye süren veri sızdırma (3 ile 20 MB/sn), 30 ile 120 saniye süren süreç artışı (120 ile 400 süreç) ve 5 ile
10 dakikada 20 ile 35 puan büyüyen bellek sızıntısı.

Deneyler üretimdeki tespit fonksiyonlarını doğrudan çağırır; değerlendirilen kod sunucuda çalışan kodla aynıdır.
Tohum değerleri sabittir ve sonuçlar tek komutla yeniden üretilebilir:

```bash
python experiments/evaluate_detection.py
python experiments/evaluate_retrieval.py
python experiments/benchmark_ingest.py
```

Kullanılan ölçütler:

| Ölçüt | Tanım |
| --- | --- |
| Duyarlılık | Süresi içinde en az bir kez alarm üretilen olayların oranı |
| Yanlış alarm | Olay dışındaki ardışık alarm ölçümleri tek alarm sayılır (sunucu süren durum için tek uyarı açık tutar); bilgisayar başına günlük olarak verilir |
| Kesinlik | Yakalanan olay sayısının, yakalanan olay ve yanlış alarm toplamına oranı |
| F1 | Duyarlılık ve kesinliğin harmonik ortalaması |
| Tespit gecikmesi | Olayın başlangıcı ile ilk alarm arasındaki süre |

Ölçümler Apple Silicon (8 çekirdek) bir bilgisayarda, Python 3.14 ve PostgreSQL 16 ile alınmıştır.

### 6.2 İstatistiksel anomali tespiti

40 bilgisayar, bilgisayar başına 4 saat (toplam 115.200 ölçüm) ve 120 olay (her türden 30) kullanılmıştır. Üç
yöntem karşılaştırılmıştır:

- **A, klasik z skoru:** tek ölçüm, taban değeri yok.
- **B, taban değerleri:** A yöntemine sapma tabanı ve işletimsel taban eklenmiş hali; karar tek ölçüme dayanır.
- **C, üretimdeki yöntem:** B yöntemine ardışık ölçüm şartı ($N = 3$) eklenmiş hali.
- **D, sağlam taban:** C yönteminde ortalama ve standart sapma yerine ortanca ve ortanca mutlak sapma.

Varsayılan eşikte ($\tau = 3$) sonuçlar:

| Yöntem | Duyarlılık | Kesinlik | F1 | Yanlış alarm (bilgisayar başına günlük) | Ortanca gecikme |
| --- | --- | --- | --- | --- | --- |
| A, klasik z skoru | %100,0 | %7,3 | 0,136 | 228,8 | 0 sn |
| B, taban değerleri | %98,3 | %20,1 | 0,334 | 70,2 | 0 sn |
| C, üretimdeki yöntem | %98,3 | %78,7 | 0,874 | 4,8 | 10 sn |
| D, sağlam taban | %98,3 | %73,3 | 0,840 | 6,5 | 10 sn |
| Yalnızca sabit eşik kuralı | işlemci %6,7; bellek %40,0 | | | 0,0 | 88 sn; 368 sn |

Eşik taraması:

| $\tau$ | A: duyarlılık | A: yanlış alarm | B: duyarlılık | B: yanlış alarm | C: duyarlılık | C: yanlış alarm | C: F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1,5 | %100,0 | 1888,8 | %99,2 | 80,0 | %99,2 | 6,2 | 0,850 |
| 2,0 | %100,0 | 1025,4 | %99,2 | 75,9 | %99,2 | 5,6 | 0,862 |
| 2,5 | %100,0 | 484,5 | %99,2 | 73,2 | %99,2 | 5,0 | 0,875 |
| 3,0 | %100,0 | 228,8 | %98,3 | 70,2 | %98,3 | 4,8 | 0,874 |
| 3,5 | %100,0 | 136,1 | %96,7 | 67,5 | %95,8 | 4,7 | 0,865 |
| 4,0 | %100,0 | 105,2 | %91,7 | 63,9 | %91,7 | 4,5 | 0,846 |
| 5,0 | %100,0 | 70,5 | %82,5 | 51,9 | %80,8 | 4,1 | 0,795 |
| 6,0 | %98,3 | 55,4 | %75,0 | 42,8 | %71,7 | 3,5 | 0,751 |

![Anomali tespitinde eşik taraması](figures/anomali-esik-taramasi.png)

Üretimdeki yöntemin varsayılan eşikte olay türüne göre sonuçları:

| Olay türü | Duyarlılık | Ortanca gecikme | Yanlış alarm (bilgisayar başına günlük) |
| --- | --- | --- | --- |
| Ek işlemci yükü | %96,7 | 10 sn | 0,0 |
| Veri sızdırma (giden trafik) | %100,0 | 10 sn | 4,8 |
| Süreç artışı | %100,0 | 10 sn | 0,0 |
| Bellek sızıntısı | %96,7 | 265 sn | 0,0 |

Değerlendirme:

1. **Klasik z skoru kullanılamaz düzeyde gürültülüdür.** Tüm olayları yakalar, ancak her gerçek olaya karşılık
   yaklaşık on üç yanlış alarm üretir (kesinlik %7,3). Bunun nedeni Bölüm 4.3'te açıklanan normallik
   varsayımının ağ trafiği ve süreç sayısı için geçerli olmamasıdır.
2. **Taban değerleri yanlış alarmı üçte bire indirir, ancak yeterli değildir.** Kalan 70,2 yanlış alarmın
   tamamı, zararsız kısa işlemci zirvelerinden ve trafik patlamalarından kaynaklanır. Bu değerler gerçekten
   büyüktür ve tabanları aşar; onları olaylardan ayıran büyüklükleri değil, süreleridir.
3. **Ardışık ölçüm şartı belirleyici iyileştirmedir.** Duyarlılık değişmeden (%98,3) yanlış alarm 70,2'den
   4,8'e iner; karşılığında tespit 10 saniye gecikir. Deneydeki en kısa olay 30 saniye sürdüğü için bu gecikme
   duyarlılığı etkilememiştir. Kalan yanlış alarmların tamamı üç ölçüm boyunca süren meşru trafik
   patlamalarıdır; bunları olaydan ayırmak için hedef adres gibi ek bilgi gerekir.
4. **Varsayılan eşik uygun bir çalışma noktasıdır.** F1 ölçütü 2,5 ile 3,0 arasında en yüksek değerine ulaşır
   (0,875 ve 0,874). Eşiğin 4'ün üzerine çıkarılması yanlış alarmı çok az azaltırken duyarlılığı belirgin
   biçimde düşürür; kaçan olaylar, olağan yükü zaten yüksek olan bilgisayarlardaki görece küçük artışlardır.
5. **Sabit eşik tek başına yetersizdir.** Ek işlemci yükü olaylarının yalnızca %6,7'si %90 eşiğini aşmıştır.
   Veri sızdırma ve süreç artışı için sabit eşik kuralı zaten yoktur.
6. **Sağlam taban bu veride daha iyi değildir.** D yöntemi yüksek eşiklerde biraz daha duyarlıdır ($\tau = 4$
   için %94,2'ye karşı %91,7), çünkü taban dönemine giren önceki olaylar ortancayı ve MAD değerini bozmaz. Ancak
   yanlış alarm her eşikte daha yüksektir (varsayılan eşikte 6,5'e karşı 4,8). Giden trafiğin log-normal
   dağılımında MAD, kuyruğu görmediği için yayılımı küçük tahmin eder ve meşru patlamalar daha yüksek skor alır.
   Bu nedenle varsayılan yöntem değiştirilmemiştir.
7. **Yavaş değişimler geç yakalanır.** Bellek sızıntısında ortanca gecikme 265 saniyedir: değer işletimsel
   tabanı ve z eşiğini ancak sızıntı yeterince büyüdüğünde aşar. Bu, kayan pencereli yöntemin Bölüm 4.3'te
   belirtilen zayıflığının ölçülmüş halidir.

### 6.3 Sürekli eşik aşımı kuralı

40 bilgisayar ve 120 gerçek aşırı yük (1 ile 5 dakika, ölçümlerin %5'i eşiğin hemen altına iner) kullanılmıştır.
Veriye, süresi geometrik dağılan (ortalama 1,8 ölçüm) zararsız zirveler eklenmiştir.

| $N$ | Duyarlılık | Ortanca gecikme | Yüzde 95 gecikme | Yanlış alarm (bilgisayar başına günlük) | Kesinlik |
| --- | --- | --- | --- | --- | --- |
| 1 | %100 | 0 sn | 0 sn | 159,0 | %10,2 |
| 2 | %100 | 5 sn | 10 sn | 70,8 | %20,3 |
| 3 | %100 | 10 sn | 20 sn | 31,2 | %36,6 |
| 4 | %100 | 15 sn | 35 sn | 14,0 | %56,3 |
| 5 | %100 | 20 sn | 60 sn | 6,9 | %72,3 |
| 6 | %100 | 25 sn | 70 sn | 3,8 | %82,8 |

![Sürekli eşik kuralında N değerinin etkisi](figures/surekli-esik-kurali.png)

Yanlış alarm her ek ölçümde yaklaşık yarıya iner; bu oran, zirve süresinin geometrik dağılımındaki devam etme
olasılığıyla (0,45) uyumludur ve Bölüm 4.2'deki üstel azalma beklentisini doğrular. Ortanca gecikme beklendiği
gibi $(N-1) \cdot 5$ saniyedir. Yüzde 95 gecikme ise $N$ büyüdükçe daha hızlı artar, çünkü yük sırasında eşiğin
altına inen tek bir ölçüm sayımı baştan başlatır. Mutlak yanlış alarm sayıları, sentetik veride zararsız
zirvelerin sıklığına ilişkin varsayıma bağlıdır; aktarılabilir sonuç azalma oranıdır. Zirvelerin sık olduğu
ortamlarda $N$ değerinin 4 veya 5'e çıkarılması, gecikmeyi 20 saniyenin altında tutarken yanlış alarmı belirgin
biçimde azaltır. Değer panelden değiştirilebilir.

### 6.4 Başarısız oturum açma kuralı

Üç saldırı sınıfı için 300'er bilgisayar-gün ve yalnızca olağan kullanım içeren 300 bilgisayar-gün üretilmiştir.
Olağan kullanımda günde ortalama altı kez yanlış parola girilir; her seferde bir ile beş deneme yapılır.

| Saldırı sınıfı | Tanım |
| --- | --- |
| Hızlı | Dakikada 20 ile 60 deneme, 2 ile 5 dakika |
| Orta | Dakikada 2 ile 4 deneme, 10 ile 20 dakika |
| Yavaş | 3 ile 6 dakikada bir deneme, 2 saat |

Önce tek pencereli kural taranmıştır (tam tarama `experiments/results/detection.json` dosyasındadır):

| Eşik $k$ | Pencere $W$ | Hızlı | Orta | Yavaş | Yanlış uyarı (100 bilgisayar-gün başına) | Ortanca gecikme: hızlı, orta, yavaş |
| --- | --- | --- | --- | --- | --- | --- |
| 5 | 10 dk | %100 | %100 | %19 | 14,7 | 6 sn, 79 sn, 55 dk |
| 8 | 10 dk | %100 | %100 | %1 | 0,3 | 11 sn, 141 sn, 66 dk |
| 5 | 30 dk | %100 | %100 | %100 | 21,3 | 6 sn, 74 sn, 18 dk |
| 8 | 30 dk | %100 | %100 | %89 | 1,3 | 11 sn, 137 sn, 39 dk |
| 10 | 60 dk | %100 | %100 | %100 | 0,3 | |

![Oturum açma kuralında eşik ve pencere](figures/oturum-acma-kurali.png)

Tek pencereyle iki hedef birlikte sağlanamaz. Dar pencere yavaş saldırıyı kaçırır (5 deneme, 10 dakika: %19).
Geniş pencere ve yüksek eşik her şeyi yakalar, ancak hızlı saldırının bildirimi eşiğe ulaşılana kadar gecikir ve
kısa süreli bir patlama için ayrı bir örüntü bilgisi vermez. Düşük eşik ise kullanıcıların olağan yazım
hatalarında uyarı üretir (100 bilgisayar-günde 14,7 ile 21,3).

Bu sonuç üzerine kural iki pencereli hale getirilmiştir (Bölüm 4.4). İki pencereli kuralın sonuçları:

| Kısa pencere | Uzun pencere | Hızlı | Orta | Yavaş | Yanlış uyarı (100 bilgisayar-gün başına) | Ortanca gecikme: hızlı, orta, yavaş |
| --- | --- | --- | --- | --- | --- | --- |
| 5 deneme, 10 dk | yok (ilk sürüm) | %100 | %100 | %19 | 14,7 | 6 sn, 79 sn, 55 dk |
| 5 deneme, 10 dk | 10 deneme, 60 dk | %100 | %100 | %100 | 14,7 | 6 sn, 79 sn, 40 dk |
| 8 deneme, 10 dk | 10 deneme, 60 dk (varsayılan) | %100 | %100 | %100 | 0,7 | 11 sn, 138 sn, 40 dk |
| 8 deneme, 10 dk | 8 deneme, 30 dk | %100 | %100 | %89 | 1,3 | 11 sn, 137 sn, 39 dk |

Değerlendirme:

1. Uzun pencerenin eklenmesi yavaş saldırıdaki duyarlılığı %19'dan %100'e çıkarır ve yanlış uyarıyı artırmaz:
   olağan kullanımda bir saat içinde on başarısız deneme çok seyrektir.
2. Yanlış uyarıların kaynağı kısa penceredeki düşük eşiktir. Yavaş saldırılar artık uzun pencereyle yakalandığı
   için kısa pencere eşiği 5'ten 8'e çıkarılabilmiş, yanlış uyarı 14,7'den 0,7'ye inmiştir. Bedeli, hızlı
   saldırının 6 yerine 11 saniyede bildirilmesidir; bu süreye ajanın günlük tarama aralığı (en çok 30 saniye)
   eklenir.
3. Yavaş saldırıda ortanca gecikme 40 dakikadır. Bu, kuralın doğasından gelir: 3 ile 6 dakikada bir yapılan
   denemelerin onuncusu en erken yarım saat sonra gerçekleşir. Saldırgan bu sürede yalnızca on parola
   deneyebilmiştir.
4. Olağan kullanıcı davranışı sentetiktir (günde altı yanlış giriş oturumu). Yanlış uyarı sayıları bu varsayıma
   bağlıdır; iki ayar arasındaki göreli fark ve yavaş saldırının tek pencereyle yakalanamaması bu varsayımdan
   bağımsızdır. Dört değer de panelden değiştirilebilir.

### 6.5 Veri kabul başarımı

Sunucunun en sık çağrılan uç noktası yük altında ölçülmüştür (`experiments/benchmark_ingest.py`). Betik sunucuyu
ayrı bir veritabanı üzerinde başlatır ve ajan protokolüyle gerçek HTTP istekleri gönderir. Gerçek ajan gibi her
üç istekten biri süreç ve bağlantı listelerini de içerir. Sunucu tek işçi süreçle çalışmış; istemci, sunucu ve
PostgreSQL aynı bilgisayarda bulunmuştur.

İki iyileştirme yapılmış ve her biri ölçülmüştür: önce geçmiş sorgusu daraltılmış, sonra geçmiş bellekte kayan
pencere olarak tutulmuştur. Aşağıda ikisi sırasıyla verilir.

**Geçmiş uzunluğunun etkisi (birinci iyileştirme).** İlk ölçüm, yanıt süresinin bilgisayarın kayıtlı ölçüm geçmişiyle doğrusal
arttığını göstermiştir. Kaynak, her istekte 1440 ölçümün tam veritabanı nesnesi olarak yüklenmesidir; oysa
kurallar yalnızca dört sütunu okur. Sorgu bu dört sütunla sınırlandırılmıştır.

| Geçmiş (örnek) | Önce: ortanca | Önce: yüzde 95 | Sonra: ortanca | Sonra: yüzde 95 |
| --- | --- | --- | --- | --- |
| 0 | 4,6 ms | 6,7 ms | 4,6 ms | 6,9 ms |
| 360 | 7,6 ms | 9,8 ms | 5,8 ms | 8,1 ms |
| 720 | 10,4 ms | 13,7 ms | 7,1 ms | 9,1 ms |
| 1440 (kararlı durum) | 15,3 ms | 20,6 ms | 9,5 ms | 11,5 ms |

Geçmişe bağlı ek maliyet 10,7 ms'den 4,9 ms'ye inmiştir. Kalan artış, $O(H)$ maliyetli istatistik hesabından ve
satırların aktarımından kaynaklanır.

**Eş zamanlı yük (birinci iyileştirme).** Her bilgisayarın geçmişi 1440 örnekle doldurulmuş (kararlı durum) ve her düzey 15 saniye
ölçülmüştür.

| Eş zamanlı bağlantı | Önce: istek/sn | Sonra: istek/sn | Sonra: ortanca | Sonra: yüzde 95 | Sonra: yüzde 99 |
| --- | --- | --- | --- | --- | --- |
| 1 | 60,7 | 104,3 | 9,2 ms | 11,0 ms | 22,6 ms |
| 4 | 90,6 | 184,7 | 20,6 ms | 31,8 ms | 43,9 ms |
| 16 | 89,9 | 205,6 | 73,0 ms | 106,8 ms | 177,6 ms |
| 64 | 81,4 | 202,8 | 211,6 ms | 867,8 ms | 1420,1 ms |

Bu aşamada işlenen istek sayısı yaklaşık 205 istek/sn düzeyinde doymuştur; ajanlar beş saniyede bir veri
gönderdiği için bu, tek sunucu sürecinin yaklaşık 1000 bilgisayarı taşıması demektir (iyileştirmeden önce
yaklaşık 450; 2,3 kat artış). Doyumdan sonra eklenen bağlantılar yalnızca bekleme süresini artırmıştır; bu, tek
işçi süreçteki Python hesaplamasının sınırlayıcı olduğunu göstermiştir. Yanıt süresi hâlâ geçmiş uzunluğuyla
artmaktadır.

**Kayan pencere (ikinci iyileştirme).** Kalan $O(H)$ maliyeti, geçmişin bellekte tutulması ve istatistiklerin
artımlı güncellenmesiyle kaldırılmıştır (Bölüm 4.7). Etkiyi yalıtmak için yük testi aynı sürümle, aynı
bilgisayarda ve aynı oturumda art arda dört kez çalıştırılmıştır: pencere kapalı
(`SENTINEL_HISTORY_CACHE_HOSTS=0`; her istek geçmişi veritabanından okur), pencere açık, sonra aynı ikili bir
kez daha. İki çalıştırma yalnızca bu ayarda farklıdır. Tablolar birinci ikilinin sonuçlarıdır
(`experiments/results/ingest-before-window.json` ve `ingest.json`).

| Geçmiş (örnek) | Pencere kapalı: ortanca | Pencere kapalı: yüzde 95 | Pencere açık: ortanca | Pencere açık: yüzde 95 |
| --- | --- | --- | --- | --- |
| 0 | 4,9 ms | 7,7 ms | 4,4 ms | 7,1 ms |
| 360 | 5,8 ms | 8,6 ms | 4,2 ms | 6,2 ms |
| 720 | 6,8 ms | 9,2 ms | 3,9 ms | 5,8 ms |
| 1440 (kararlı durum) | 8,4 ms | 11,3 ms | 4,4 ms | 6,4 ms |

![Geçmiş uzunluğunun yanıt süresine etkisi](figures/gecmis-uzunlugu-etkisi.png)

| Eş zamanlı bağlantı | Pencere kapalı: istek/sn | Pencere açık: istek/sn | Açık: ortanca | Açık: yüzde 95 | Açık: yüzde 99 |
| --- | --- | --- | --- | --- | --- |
| 1 | 105,9 | 233,0 | 4,1 ms | 5,9 ms | 6,5 ms |
| 4 | 198,5 | 468,4 | 8,3 ms | 11,1 ms | 12,1 ms |
| 16 | 208,8 | 441,8 | 35,3 ms | 43,8 ms | 51,5 ms |
| 64 | 204,3 | 418,0 | 84,0 ms | 448,5 ms | 688,6 ms |

![Eş zamanlı yük altında veri kabulü](figures/veri-kabul-yuk-testi.png)

Grafikler pencere açıkken alınan ölçümü gösterir. İkinci ikilide pencere kapalıyken 110,4; 204,5; 212,0 ve 202,8
istek/sn, pencere açıkken 175,3; 465,1; 443,7 ve 386,8 istek/sn ölçülmüştür.

Değerlendirme:

1. Yanıt süresi artık geçmiş uzunluğuna bağlı değildir: geçmişi boş bir bilgisayar ile 1440 ölçümlük geçmişi
   olan bir bilgisayarın isteği aynı sürede (ortanca 3,9 ile 4,4 ms) yanıtlanır. Pencere kapalıyken aynı aralıkta
   süre 4,9 ms'den 8,4 ms'ye çıkar. Kuramsal $O(H)$'den $O(1)$'e iniş ölçümde doğrudan görülmektedir.
2. Doyum noktası yaklaşık 205 istek/sn'den 440 ile 470 istek/sn'ye yükselmiştir (iki ikilide de 4 ve 16
   bağlantıda 2,1 ile 2,4 kat; 64 bağlantıda 1,9 ile 2,0 kat). Beş saniyelik rapor aralığıyla bu, tek sunucu
   sürecinin yaklaşık 2200 bilgisayarı taşıması demektir. Projenin ilk sürümünde ölçülen değer saniyede 90
   istekti; o ölçüm başka bir günde alındığı için ikisinin oranı (yaklaşık beş kat) kesin bir karşılaştırma
   değil, büyüklük göstergesidir.
3. Kuyruk gecikmesi de kısalmıştır: 16 bağlantıda yüzde 99'luk yanıt süresi 128,8 ms'den 51,5 ms'ye inmiştir.
   Hiçbir düzeyde hata alınmamıştır.
4. Tek bağlantıdaki ölçüm iki ikili arasında en çok oynayan değerdir (233,0 ve 175,3 istek/sn). 4 ve 16
   bağlantıdaki ölçümler yüzde birin içinde yinelenmiş, 64 bağlantıda fark yüzde sekiz olmuştur. Karşılaştırma
   4 ve 16 bağlantı üzerinden okunmalıdır.
5. Kazancın bedeli bellektir: bilgisayar başına 100 KB'nin altında, varsayılan sınırla en çok 200 MB. Sunucu
   yeniden başladıktan sonra her bilgisayarın ilk isteği geçmişi bir kez okur; bu soğuk başlangıç ayrıca
   ölçülmemiştir.
6. Gerçek kullanımda ajanlar isteklerini arka arkaya değil aralıklı gönderir; doyum noktasının altında ortanca
   yanıt süresi 4 ile 10 ms düzeyindedir.
7. Veritabanı asıl kaynak olmayı sürdürdüğü ve pencere her raporda veritabanıyla eşitlendiği için işçi süreç
   sayısı artırılabilir. WebSocket yayınının ve eşik önbelleğinin süreçler arasında paylaşılması bu durumda ek
   çalışma gerektirir (Bölüm 8).

**Girdi onarımının maliyeti.** Ajan raporlarının sunucuya girerken onarılması (Bölüm 5.2) her isteğe iş ekler.
Maliyeti ölçmek için yük testi aynı bilgisayarda, aynı oturumda ve art arda, onarım katmanı eklenmeden önceki
ve sonraki sürümle çalıştırılmıştır (sonraki sürüm iki kez):

| Sürüm | 1 bağlantı: ortanca | 16 bağlantı: istek/sn | 64 bağlantı: istek/sn |
| --- | --- | --- | --- |
| Onarım katmanından önce | 10,3 ms | 177,2 | 164,7 |
| Onarım katmanıyla, birinci ölçüm | 10,6 ms | 167,9 | 164,1 |
| Onarım katmanıyla, ikinci ölçüm | 10,8 ms | 170,1 | 160,1 |

Onarım katmanı istek başına yaklaşık 0,4 ms ekler ve doyum noktasını yaklaşık %4 düşürür. Katmanın ilk hali her
raporun tamamını Python ile dolaşıyordu; aynı saat içinde alınan (ancak bu üç ölçümle art arda olmayan) bir
ölçümde tek bağlantıdaki ortanca süre 11,5 ms idi. Raporun yeniden kodlanarak taranması ve onarım geçişinin
yalnızca gerektiğinde çalıştırılması eklenen süreyi yaklaşık üçte birine indirmiştir. Bu
karşılaştırma kayan pencere eklenmeden önce yapılmıştır ve mutlak değerleri birinci iyileştirmenin tablosundan
düşüktür, çünkü ölçümler farklı bir günde ve bilgisayar başka işlerle de meşgulken alınmıştır; karşılaştırma
yalnızca aynı oturumdaki üç ölçüm arasında anlamlıdır.

### 6.6 Gerçek veri üzerinde doğrulama

Önceki bölümlerdeki taramalar üretilmiş veriye dayanır. Kuralların gerçek ölçümlerde de aynı biçimde
davrandığını görmek için ayrı bir doğrulama yapılmıştır (`experiments/validate_real.py`). Bu betik veri üretmez:
ajanın gerçek toplayıcılarını geliştirme bilgisayarında beş saniyede bir çalıştırır ve ölçümleri üretimdeki
tespit fonksiyonlarına verir. Altı dakikalık olağan dönemden sonra zamanı bilinen gerçek yükler oluşturulur ve
her biri iki kez yinelenir:

| Yük | Nasıl oluşturuldu | Süre |
| --- | --- | --- |
| İşlemci | Sekiz çekirdeğin tamamında meşgul döngü çalıştıran süreçler | 60 sn |
| Süreç artışı | Kısa süreliğine başlatılan 250 süreç | 45 sn |
| Giden trafik | Ağ yığını üzerinden aynı bilgisayardaki bir alıcıya gönderilen 8 MB/sn veri | 45 sn |

Kayıt boyunca bilgisayar olağan biçimde kullanılmaya devam etmiştir. Sonuçlar (240 ölçüm, 20 dakika, varsayılan
ayarlar):

| Yük | Yinelenme | Yakalanan | Gecikme | Tetiklenen kural |
| --- | --- | --- | --- | --- |
| İşlemci | 2 | 2 | 20 sn, 20 sn | `anomaly.cpu`, `perf.cpu` |
| Süreç artışı | 2 | 2 | 15 sn, 15 sn | `anomaly.processes` |
| Giden trafik | 2 | 2 | 20 sn, 20 sn | `anomaly.upload` |
| Yük dışındaki 12 dakika | | 0 alarm | | |

![Gerçek ölçümler, oluşturulan yükler ve alarm üreten ölçümler](figures/gercek-veri-dogrulama.png)

Değerlendirme:

1. Altı yükün altısı da yakalanmıştır. Gecikme 15 ile 20 saniyedir; ardışık üç ölçüm şartının kuramsal alt
   sınırı olan 10 saniyeye (Bölüm 4.2) bir veya iki ölçüm eklenmiştir, çünkü yük bir ölçüm aralığının ortasında
   başlar ve ilk ölçüm yükün yalnızca bir bölümünü görür. Sentetik veride ölçülen 10 saniyelik ortanca gecikme
   bu nedenle iyimserdir; gerçek değer 15 ile 20 saniyedir.
2. Kayıt sırasında bilgisayarın kendi kullanımından kaynaklanan iki işlemci zirvesi oluşmuştur (üçüncü ve on
   birinci dakikalarda yaklaşık %40). İkisi de alarm üretmemiştir: ilki tek ölçüm sürmüş, ikisi de %50 işletimsel
   tabanının altında kalmıştır. Bu, taban değerlerinin ve ardışık ölçüm şartının gerçek veride de amaçlandığı
   gibi çalıştığını gösterir.
3. Olağan dönemde giden trafik ortalama 0,73 MB/sn'dir ve sentetik verinin varsaydığından düzenlidir; 8 MB/sn'lik
   yük bu tabandan açık biçimde ayrılmıştır.
4. Yük dışındaki 12 dakikada hiç alarm üretilmemiştir. Bu süre yanlış alarm oranı hakkında istatistiksel bir
   sonuç çıkarmaya yetmez; yalnızca kuralların olağan kullanımda sürekli alarm üretmediğini gösterir.

Kapsam dışı kalanlar: bellek yükü bilgisayarın kararlılığını riske atacağı için, parola tahmin saldırısı ise
işletim sisteminin gerçek oturum açma günlüğüne sahte kayıt yazmayı gerektireceği için gerçek veriyle
denenmemiştir. Ölçümlerin tamamı `experiments/results/real.json` dosyasındadır; dosyada bilgisayar adı,
kullanıcı adı veya süreç adı bulunmaz. Doğrulama herhangi bir bilgisayarda tek komutla yinelenebilir.

### 6.7 Kesinti dayanıklılığı

Bir izleme sisteminin en çok gerek duyulduğu an, bir şeylerin bozulduğu andır; sunucunun kapalı olduğu sürede
oluşan kayıtların kaybolmaması gerekir. Bu özellik gerçek bileşenlerle ölçülmüştür
(`experiments/validate_resilience.py`). Betik veri üretmez ve hiçbir bileşeni taklit etmez: gerçek sunucuyu
(uvicorn ve PostgreSQL) ve gerçek ajanı (`python -m sentinel_agent`) ayrı süreçler olarak başlatır, ajanın
bütünlüğünü izlediği bir dosyayı gerçekten değiştirir. Her değişikliğin içeriği farklıdır; ürettiği olay
sunucuda SHA-256 özetiyle tek tek izlenir. Böylece kayıp, yinelenme ve sıra doğrudan sayılır. Ajan varsayılan
ayarlarla çalışmıştır (rapor aralığı 5 sn, yeniden deneme aralığı en çok 60 sn); yalnızca bütünlük tarama
aralığı izin verilen en küçük değere (5 sn) indirilmiştir. Her durumda altı değişiklik yapılmıştır.

Son durumda ajan ile sunucu arasına bir aktarıcı yerleştirilir. Aktarıcı içeriğe dokunmaz, baytları olduğu
gibi iletir; 60 saniye boyunca isteği sunucuya ulaştırır ama sunucunun yanıtını ajana iletmeden bağlantıyı
kapatır. Bu, ağda yanıtın yolda kaybolmasının karşılığıdır: sunucu raporu işlemiş ve saklamıştır, ajan ise
bunu öğrenememiştir ve aynı olayları yeniden gönderir.

| Durum | Üretilen | Ulaşan | Kayıp | Yinelenen | Sıra korundu |
| --- | --- | --- | --- | --- | --- |
| Olağan çalışma | 6 | 6 | 0 | 0 | Evet |
| Sunucu 120 sn kapalı, ajan çalışıyor | 6 | 6 | 0 | 0 | Evet |
| Sunucu kapalıyken ajan süreci öldürülüyor (SIGKILL), yeniden başlatılıyor | 6 | 6 | 0 | 0 | Evet |
| Sunucu raporu işliyor, yanıt 60 sn boyunca ajana ulaşmıyor | 6 | 6 | 0 | 0 | Evet |

| Ölçüm | Sonuç |
| --- | --- |
| Olağan çalışmada değişiklikten panelde görünmeye kadar | Ortanca 10,0 sn, en çok 10,2 sn |
| 120 sn kesintiden sonra, sunucunun yanıt vermesinden tüm olayların ulaşmasına kadar | 13,8 sn |
| Öldürülen ajanın o anda diskteki kuyruğunda bulunan olay | 6 / 6 |
| Yeniden başlatılan ajanla, sunucunun yanıt vermesinden tüm olayların ulaşmasına kadar | 9,3 sn |
| Saklanan olay zamanı ile ajanın değişikliği gördüğü an arasındaki en büyük fark | 0,25 sn |
| Ajan durdurulduktan sonra çevrimdışı uyarısının açılması (eşik 30 sn, denetim 30 sn'de bir) | 55,3 sn |
| Ajan yeniden başladıktan sonra çevrimdışı uyarısının kapanması | 0,3 sn |
| Yanıtı ajana ulaşmayan, sunucunun işlediği rapor | 3 |
| Bu raporların yeniden gönderilmesinde sunucunun tanıyıp saklamadığı olay kopyası | 8 |
| Yanıtlar yeniden iletilmeye başladıktan sonra ajanın ilk kabul edilen raporu | 15,0 sn |

Değerlendirme:

1. Dört durumda da kayıp, yinelenme ve sıra bozulması yoktur. Kesinti sırasında oluşan olaylar sunucuya
   oluştukları sırayla ve kendi zamanlarıyla ulaşmıştır: saklanan zaman, teslim anını değil ajanın değişikliği
   gördüğü anı gösterir (fark en çok 0,25 sn). Olay incelemesinde zaman çizelgesinin doğruluğu buna bağlıdır.
2. Olağan gecikme yaklaşık 10 saniyedir ve iki aralığın toplamıdır: değişikliğin bir sonraki bütünlük
   taramasında görülmesi (en çok 5 sn) ve olayın bir sonraki raporla gönderilmesi (en çok 5 sn).
3. Kesinti sonrası ulaşma süresi yeniden deneme aralığına bağlıdır. Aralık her başarısız denemede ikiye
   katlanır ve 60 saniyede sınırlanır; bu nedenle en kötü durumda ulaşma süresi 60 saniyedir. Bu ölçümde
   ajanın sıradaki denemesi sunucu döndükten 13,8 saniye sonraya denk gelmiştir. Sınırlı aralık bir ödünleşimdir: daha kısa bir sınır
   kesintiden çıkışı hızlandırır, ancak yeni açılan bir sunucuya bütün ajanların sık aralıklarla yüklenmesine
   yol açar.
4. Üçüncü durum, ajanın uyarı almadan sonlandırılmasını (güç kesintisi, sürecin öldürülmesi) sınar. Ajan
   kesinti süresince her yeni olayı diskteki kuyruğa da yazdığı için öldürüldüğü anda altı olayın altısı
   diskteydi. Bu deney hazırlanırken iki kusur bulunmuş ve giderilmiştir: kuyruk yalnızca başarısız gönderim
   denemelerinde yazılıyordu (iki deneme arasında toplanan olaylar bellekte bekliyordu), ve gönderilmekte olan
   raporun olayları o sırada yazılan kuyruk dosyasında yer almıyordu.
5. Çevrimdışı uyarısının açılma süresi eşik ile denetim aralığının toplamıyla sınırlıdır (burada en çok 60
   sn); ölçülen 55,3 saniye bu aralığın içindedir. Uyarı, ajanın ilk raporuyla aynı istekte kapanır.
6. Son durum, en az bir kez teslimin kaçınılmaz yan etkisini sınar. Yanıtların iletilmediği 60 saniyede ajan üç
   rapor göndermiş, üçü de sunucuda işlenmiş, ajan hiçbirinin sonucunu öğrenememiştir. Ajan her seferinde
   önceki olayları da içeren raporu yeniden gönderdiği için sunucuya toplam sekiz olay kopyası ulaşmıştır.
   Sunucu bunların sekizini de olay kimliğinden tanımış ve saklamamıştır; altı olayın her biri veritabanında
   bir kez yer alır. Kimlik denetimi olmasaydı aynı altı olay için on dört kayıt oluşur, dosya bütünlüğü
   uyarılarının tekrar sayıları da aynı ölçüde artardı. Sayaç sunucunun kendi ölçümünden
   (`sentinel_duplicate_events_total`) okunmuştur.

Ölçümün kapsamı dardır: tek bilgisayar, yerel ağ arayüzü, durum başına altı olay ve tek çalıştırma. Sonuç bir
olasılık kestirimi değil, mekanizmanın gerçek bileşenlerle uçtan uca çalıştığının gösterimidir. Sunucu
erişilebilirken ajan öldürülürse, son rapordan sonra toplanan ve henüz gönderilmemiş olaylar (en çok bir rapor
aralığı, 5 sn) kaybolur; bu durum ölçülmemiştir. Olay kimlikleri saklama süresi (varsayılan 14 gün) boyunca
tutulur; bundan eski bir olayın yeniden gönderilmesi tanınmaz. Ölçümlerin tamamı
`experiments/results/resilience.json` dosyasındadır.

### 6.8 Bilgi erişimi ve metin analitiği

**Veri.** Bu deneyde sentetik veri kullanılmamıştır. LogHub derlemesinin [25] OpenSSH, Linux ve Windows örnekleri alınmıştır:
her biri 2000 gerçek satırdır ve her satırın hangi yazdırma deyiminden geldiği derlemeyi hazırlayanlarca etiketlenmiştir. Veri,
lisans metniyle birlikte `experiments/data/loghub` dizinindedir. Yinelenen metinler ayıklandığında 1982 farklı kayıt kalır.

**Sorgular.** Bir sistem yöneticisinin sorabileceği 20 bilgi ihtiyacı yazılmış, her biri hem İngilizce hem Türkçe sorguya
dönüştürülmüştür (40 sorgu). İlgililik deyim düzeyinde iki dereceyle belirlenmiştir: 2 ihtiyacı karşılar, 1 onunla ilişkilidir.
Sorgular, dereceler ve eş anlamlı grupları ilk çalıştırmadan önce yazılmış, sonuçlar görüldükten sonra değiştirilmemiştir.
BM25 sabitleri de bu veriye göre ayarlanmamıştır.

**Ölçütler.** Ortalama kesinlik (MAP) sıralamanın tamamını, nDCG@10 [26] derecelerle ilk on sonucu, P@10 ilk ondaki ilgili payını
ölçer. Ondan az ilgili kaydı olan sorgularda P@10 en iyi durumda bile 1'e ulaşamaz; mutlak değeri bu yüzden düşüktür. Yöntemler arası MAP farkı,
eşleştirilmiş rastgeleleştirme sınamasıyla (20.000 yineleme) değerlendirilmiştir [27].

| Yöntem | MAP | nDCG@10 | P@10 | MAP, İngilizce | MAP, Türkçe |
| --- | --- | --- | --- | --- | --- |
| Alt dize (önceki arama) | 0,127 | 0,141 | 0,060 | 0,254 | 0,000 |
| Tüm sözcükler geçmeli | 0,231 | 0,274 | 0,105 | 0,462 | 0,000 |
| TF-IDF, kosinüs | 0,433 | 0,477 | 0,233 | 0,764 | 0,102 |
| BM25 | 0,471 | 0,503 | 0,245 | 0,802 | 0,141 |
| BM25 + kök bulma | 0,471 | 0,505 | 0,235 | 0,802 | 0,141 |
| **BM25 + kök bulma + eş anlam (kullanılan)** | **0,771** | **0,771** | **0,400** | **0,852** | **0,690** |

![Arama yöntemlerinin karşılaştırması](figures/arama-yontemleri.png)

Kullanılan yöntem diğerlerinin her birinden anlamlı biçimde iyidir ($p < 0.001$).

1. En büyük kazanç sıralamanın kendisinden gelir: İngilizce sorgularda MAP 0,254'ten 0,802'ye çıkar. Önceki arama,
   sözcükler kayıtta bitişik ve aynı sırada değilse hiçbir şey bulmaz.
2. Türkçe sorgular yalnızca eş anlamlılarla kullanılabilir olur (0,141'den 0,690'a). İngilizce sorgularda katkı küçüktür.
3. **Kök bulmanın bu veride ölçülebilir katkısı yoktur.** Derlem İngilizce ve kısa iletilerden oluşur. Türkçe
   çekimleri ("oturumların", "oturum") birleştirdiği birim testleriyle gösterilmiş, erişim başarımına etkisi ölçülmemiştir.
4. En zayıf sorgular "geçersiz paket hatası" (0,04) ile "çok fazla kimlik doğrulama hatası"dır (0,17). Nedeni geniş
   eş anlamlı gruplarıdır: "geçersiz" ile aynı grupta bulunan "unknown", "user unknown" iletilerini; "hata" ile aynı gruptaki "error",
   `error:` ile başlayan kısa iletileri öne taşır. Bu sözcükler derlemde "invalid package"tan seyrek olduğu için ağırlıkları da büyüktür.
5. $k_1$ (0,6 ile 2,0) ve $b$ (0 ile 1) değiştirildiğinde MAP 0,724 ile 0,772 arasında kalır; seçilen değerler belirleyici değildir.

**Benzer kayıtlar.** Eşi bulunan 1824 kaydın her biri için en benzer on kayıt istenmiştir. Bunların %91,8'i aynı deyimden gelir;
rastgele seçimde bu oran %17,5 olurdu.

**Kalıp çıkarma.** Gruplama doğruluğu, bir iletiyi ancak grubunun tamamı doğruysa sayar; ikili F1 aynı grupta olması
gereken ileti çiftlerini değerlendirir ve tek bir yabancı üyeyi bağışlar.

| Günlük | Gerçek deyim | Bulunan kalıp | Gruplama doğruluğu | İkili F1 | İkili F1, yalnızca aynı metin |
| --- | --- | --- | --- | --- | --- |
| OpenSSH | 27 | 23 | 0,718 | 0,998 | 0,529 |
| Linux | 118 | 111 | 0,742 | 0,993 | 0,095 |
| Windows | 50 | 45 | 0,571 | 0,995 | 0,345 |

![Kalıp çıkarmanın benzerlik eşiğine duyarlılığı](figures/gunluk-kaliplari.png)

İki ölçüt arasındaki fark hatanın türünü gösterir: büyük gruplara birkaç yakın ileti karışmaktadır. Windows'ta 608 satırlık grup, tek bir
farklı satır yüzünden tümüyle yanlış sayılır. 0,6 ile 0,7 arasındaki eşik bu üç örnekte daha iyi sonuç verir; eşik, sonuçlara bakılarak
seçilmiş olmaması için önceden belirlenen 0,5'te bırakılmıştır.

**Süre.** 20.000 kayıtlık dizin 0,54 saniyede kurulur, sorgu ortancası 2,3 ms, en uzunu 12 ms'dir (tek çekirdek). Dizin ayrı iş
parçacığında kurulur.

**Kapsam.** İlgililik dereceleri tek kişi tarafından verilmiştir ve aynı kişi eş anlamlı gruplarını da, günlüklerdeki deyimleri
görerek yazmıştır; sorgularda
kullanılan sözcüklerin gruplarda bulunma olasılığı bu nedenle bağımsız kullanıcılarınkinden yüksektir. Türkçe sorgulardaki
0,690 değeri iyimser bir kestirim sayılmalıdır. Sonuçların tamamı `experiments/results/retrieval.json` dosyasındadır ve
`python experiments/evaluate_retrieval.py` ile birkaç saniyede yeniden üretilir.

## 7. Sınırlılıklar

- **Metin araması.** Eş anlamlı grupları elle yazılmıştır; grupta bulunmayan bir sözcüğün çevirisi bulunmaz. Yöntem sözcüklere
  dayanır, cümlenin anlamını modellemez: olumsuzluk ve sözcük sırası dikkate alınmaz. Dizin en yeni 20.000 kaydı kapsar.
  Sorguların ilgililik dereceleri tek kişinindir (Bölüm 6.8).
- **Verinin kapsamı.** Parametre taramaları (Bölüm 6.2 ile 6.4) üretilmiş veriye dayanır. Mutlak yanlış alarm
  sayıları, zararsız olayların sıklığına ilişkin varsayımları yansıtır; yöntemler arasındaki göreli farklar daha
  güvenilirdir. Gerçek veri doğrulaması (Bölüm 6.6) tek bilgisayarda ve kısa sürelidir; birden çok bilgisayarın
  bulunduğu gerçek bir kurum ortamında uzun süreli ölçüm yapılmamıştır.
- **Windows.** Geliştirme ve ölçümler macOS üzerinde yapılmıştır. Windows toplayıcıları (PowerShell ve CIM) her
  gönderimde GitHub Actions üzerindeki gerçek bir Windows Server 2025 çalıştırıcısında yürütülür ve ölçüm,
  süreç, ağ, güvenlik duvarı, Microsoft Defender, başlangıç öğeleri ve Olay Günlüğü verilerini hatasız
  toplamaktadır. Windows kurulum betiği (servis olarak kurulum) ve bir Windows istemcinin sunucuyla uzun süreli
  çalışması ise denenmemiştir.
- **Dağıtım ortamı.** Docker Compose yığını tek bilgisayarda, o bilgisayarı izleyen ajanla çalıştırılarak
  doğrulanmıştır (Bölüm 5.4). Birden çok fiziksel bilgisayarın bulunduğu gerçek bir ağda, TLS sonlandırması ve
  ağ gecikmesiyle birlikte denenmemiştir.
- **İmza tabanlı kurallar.** Süreç adı ve port listeleri kolayca atlatılabilir: yeniden adlandırılan bir araç
  veya farklı bir port kuralı tetiklemez. Bu kurallar bilinen araçların dikkatsiz kullanımını yakalar.
- **Ajan güvenilirliği.** Sunucu, ajanın bildirdiği veriye güvenir. Yönetici yetkisi ele geçirilmiş bir
  bilgisayarda ajan durdurulabilir (bu durumda çevrimdışı uyarısı oluşur) veya yanıltıcı veri gönderebilir.
- **Olay teslimi.** Ajan olayları en az bir kez teslim eder; sunucu yinelenenleri olay kimliğiyle ayıklar. Sunucu
  erişilebilirken uyarısız sonlandırılan bir ajan, son rapordan sonra topladığı olayları kaybeder (Bölüm 6.7).
  Ölçüm örnekleri kimlik taşımaz: yanıtı kaybolan bir raporun ölçümü saklanmış olarak kalır, yeniden gönderilen
  rapor ise o andaki yeni ölçümü taşır.
  Ajanın bellekteki kuyruğu 5000 olayla sınırlıdır; daha uzun kesintilerde en eski olaylar bırakılır.
- **Bellekteki pencere.** Ölçüm geçmişi sunucu sürecinin belleğinde tutulur (bilgisayar başına 100 KB'nin
  altında, varsayılan sınırla en çok 200 MB). Sunucu yeniden başladığında her bilgisayarın ilk raporu geçmişi
  veritabanından okur; çok sayıda ajanın aynı anda döndüğü bir yeniden başlatmada ilk raporlar daha yavaş
  yanıtlanır.
- **İşlem kaydı zinciri.** Zincir gizli anahtar kullanmaz: tablonun tamamını yeniden yazabilen veya son
  kayıtları silebilen biri tutarlı bir zincir bırakabilir. Bunu saptamak, mührün düzenli olarak alınıp sunucunun
  dışında saklanmasını gerektirir. Günlük mühür açıksa bu kendiliğinden yapılır; mühür kendisinden sonraki kayıtları
  kapsamaz (Bölüm 4.11).
- **Yeni kanallar ve yedek.** Syslog aktarımı (TLS dahil) yerel alıcılarla sınanmış, gerçek bir SIEM ürünüyle
  denenmemiştir. Otomatik yedek sunucunun kendi diskindedir. Ağ kısıtlaması, istemcinin gerçek adresini iletmeyen kapsayıcı
  ortamlarında (Docker Desktop) kullanılamaz. Eşik önerileri ve öncelik ağırlıkları gerçek bir kurumda sınanmamıştır.
- **Yazılım ilkesi ve e-posta.** İlke yalnızca envanterde görünen programları denetler; sürümünü bildirmeyen program
  için sürüm kuralı çalışmaz. E-posta gönderimi yerel bir deneme sunucusuyla sınanmış, gerçek bir sağlayıcıyla
  denenmemiştir.
- **Yayılma kuralları.** Yayılan program kuralı kurumun kendi toplu kurulumlarını saldırıdan ayıramaz; bu nedenle orta önemdedir ve
  planlı dağıtımda susturulması gerekir. İki kuralın eşikleri gerçek bir kurumda ölçülmemiştir.
- **Uyumluluk.** Uyumluluk sayfası yalnızca ajanın ölçebildiği maddeleri kapsar; süreç ve belge gerektiren
  maddeler değerlendirilmez.
- **Tek değişkenli analiz.** Her ölçü ayrı değerlendirilir. Ölçüler arası ilişkiler (örneğin süreç sayısı
  değişmeden artan trafik) modellenmez. Olağan gün grafiği günün saatine bağlı örüntüyü gösterir, ancak kurallar onu kullanmaz.
- **Yavaş saldırılar.** Denemelerini saatte on denemenin altında tutan tek bilgisayarlı bir parola tahmin
  saldırısı ile hem kaynak adresini hem hesabı her denemede değiştiren dağıtık bir saldırı kuralların altında kalır (Bölüm 4.4
  ve 4.8). Eğilim kuralları doğrusal artışı öngörür; düzensiz büyüyen kaynak tüketimini öngöremez (Bölüm 4.9).

## 8. Sonuç ve Gelecek Çalışmalar

Proje, danışman gereksinimlerinin tamamını karşılayan çalışır bir sistem ortaya koymuştur: ajanlar sınırsız
sayıda bilgisayardan veri toplar, sunucu veriyi PostgreSQL üzerinde saklayıp değerlendirir, loglar Elasticsearch
üzerinden Kibana ve Grafana'ya ulaşır, yönetim web paneli üzerinden yapılır.

Sistem yalnızca gerçek ajan verisiyle çalışır; kuralların gerçek ölçümlerdeki davranışı ayrıca doğrulanmıştır
(Bölüm 6.6).

Deneysel çalışma üç noktada tasarımı doğrudan değiştirmiştir. Anomali kuralına ardışık ölçüm şartı eklenmiş ve
aynı duyarlılıkta yanlış alarm on dörtte birine inmiştir. Oturum açma kuralı iki pencereli hale getirilmiş;
yavaş saldırılardaki duyarlılık %19'dan %100'e çıkarken yanlış uyarı yirmide birine inmiştir. Geçmiş sorgusu
daraltılmış ve tek sürecin kapasitesi 2,3 katına çıkmıştır; kalan doğrusal maliyetin kaynağı da aynı ölçümle
görülmüş, kayan pencere ve artımlı istatistikle kapasite bir kez daha yaklaşık iki katına çıkarılmıştır. Kesinti
deneyi ise ajanın disk kuyruğundaki iki kusuru ortaya çıkarmıştır; yanıtı kaybolan raporların yinelenen kayıt üretmesi olay kimliğine dayalı ayıklamayla
giderilmiş ve aynı deneyde doğrulanmıştır (Bölüm 6.7). Bir deney de olumsuz sonuç vermiş, sağlam taban
seçeneği ölçüme dayanarak varsayılan yapılmamıştır. Bu kararların hiçbiri ölçüm yapılmadan verilemezdi.

Öncelik sırasıyla gelecek çalışmalar:

1. Metin aramasının birden çok kişinin verdiği ilgililik dereceleriyle ve Türkçe günlüklerle ölçülmesi, sözcük vektörleriyle
   karşılaştırılması.
2. Tüm yığının Windows istemcilerle gerçek bir ağda uzun süreli denenmesi ve eşiklerin gerçek veriyle ayarlanması.
3. Bilgisayarlar arası ilişkilendirmenin envantere girmeyen programlara taşınması: aynı dosya özetinin kısa sürede birden çok
   bilgisayarda görülmesine göre birleştirme.
4. Olağan gün verisinin tespite katılması: taban döneminin günün saatine göre ayrılması ve ağır kuyruklu ölçüler için logaritmik dönüşümden sonra
   sağlam istatistiklerin denenmesi.
5. Birden çok işçi süreç için WebSocket yayınının ve ayar önbelleğinin PostgreSQL bildirimleri üzerinden
   paylaşılması.
6. Günlük mührün bildirim kanallarının yanında bir zaman damgası hizmetine (RFC 3161) gönderilmesi.
7. Sağlam taban seçeneği için ortancanın kayan pencerede artımlı izlenmesi (sıralı yapı veya iki yığın).

## 9. Kaynakça

1. V. Chandola, A. Banerjee, V. Kumar. "Anomaly Detection: A Survey." ACM Computing Surveys, 41(3), 2009.
2. D. C. Montgomery. Introduction to Statistical Quality Control. Wiley.
3. K. Kent, M. Souppaya. Guide to Computer Security Log Management. NIST Special Publication 800-92, 2006.
4. K. Scarfone, P. Mell. Guide to Intrusion Detection and Prevention Systems (IDPS). NIST Special Publication 800-94, 2007.
5. MITRE ATT&CK. T1110: Brute Force. https://attack.mitre.org/techniques/T1110/
6. MITRE ATT&CK. T1070.001: Indicator Removal, Clear Windows Event Logs. https://attack.mitre.org/techniques/T1070/001/
7. Microsoft. Windows güvenlik denetim olayları belgeleri (4625, 4740, 4720, 1102, 7045). https://learn.microsoft.com/windows/security/threat-protection/auditing/
8. FastAPI belgeleri. https://fastapi.tiangolo.com/
9. PostgreSQL 16 belgeleri. https://www.postgresql.org/docs/16/
10. Elastic Stack belgeleri. https://www.elastic.co/guide/
11. MITRE ATT&CK for Enterprise. https://attack.mitre.org/techniques/enterprise/
12. N. J. Higham. Accuracy and Stability of Numerical Algorithms. SIAM, 2. baskı, 2002.
13. T. F. Chan, G. H. Golub, R. J. LeVeque. "Algorithms for Computing the Sample Variance: Analysis and Recommendations." The American Statistician, 37(3), 1983.
14. S. Haber, W. S. Stornetta. "How to Time-Stamp a Digital Document." Journal of Cryptology, 3(2), 1991.
15. B. Schneier, J. Kelsey. "Secure Audit Logs to Support Computer Forensics." ACM Transactions on Information and System Security, 2(2), 1999.
16. OWASP CycloneDX 1.6 belirtimi. https://cyclonedx.org/specification/overview/
17. OASIS. STIX Version 2.1. https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
18. 6698 sayılı Kişisel Verilerin Korunması Kanunu.
19. R. Gerhards. The Syslog Protocol. RFC 5424, IETF, 2009.
20. H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, IETF, 1997.
21. S. Robertson, H. Zaragoza. "The Probabilistic Relevance Framework: BM25 and Beyond." Foundations and Trends in Information Retrieval, 3(4), 2009.
22. C. D. Manning, P. Raghavan, H. Schütze. Introduction to Information Retrieval. Cambridge University Press, 2008.
23. G. Salton, C. Buckley. "Term-Weighting Approaches in Automatic Text Retrieval." Information Processing & Management, 24(5), 1988.
24. P. He, J. Zhu, Z. Zheng, M. R. Lyu. "Drain: An Online Log Parsing Approach with Fixed Depth Tree." IEEE ICWS, 2017.
25. J. Zhu, S. He, P. He, J. Liu, M. R. Lyu. "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics." ISSRE, 2023. https://github.com/logpai/loghub
26. K. Järvelin, J. Kekäläinen. "Cumulated Gain-Based Evaluation of IR Techniques." ACM Transactions on Information Systems, 20(4), 2002.
27. M. D. Smucker, J. Allan, B. Carterette. "A Comparison of Statistical Significance Tests for Information Retrieval Evaluation." ACM CIKM, 2007.

## 10. Lisans

Projenin kodu ve belgeleri MIT lisansı ile sunulur (`LICENSE`). Kullanılan üçüncü taraf bileşenler ve lisansları
`THIRD_PARTY_NOTICES.md` dosyasındadır; panele derlenen kitaplıkların ve yazı tiplerinin lisans metinleri panelle birlikte
dağıtılır. MITRE ATT&CK® adları için: © 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.
