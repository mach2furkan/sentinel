<a id="top"></a>

# Sentinel

<p align="center">
  <img src="docs/readme/banner.svg" width="100%" alt="Sentinel">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/S%C3%BCr%C3%BCm-1.5.0-8b5cf6?style=for-the-badge" alt="Sürüm 1.5.0">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-async-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/PostgreSQL-14%2B-336791?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL">
  <img src="https://img.shields.io/badge/React-TypeScript-0ea5e9?style=for-the-badge&logo=react&logoColor=white" alt="React">
  <br>
  <img src="https://img.shields.io/badge/Ajan-Windows%20%7C%20Linux%20%7C%20macOS-6366f1?style=for-the-badge&logo=windowsterminal&logoColor=white" alt="Ajan">
  <img src="https://img.shields.io/badge/Testler-641%20ge%C3%A7iyor-22c55e?style=for-the-badge&logo=pytest&logoColor=white" alt="Testler">
  <img src="https://img.shields.io/badge/Elastic-Kibana%20%2B%20Grafana-f59e0b?style=for-the-badge&logo=elasticsearch&logoColor=white" alt="Elastic">
  <a href="LICENSE"><img src="https://img.shields.io/badge/Lisans-MIT-64748b?style=for-the-badge" alt="Lisans: MIT"></a>
</p>

<p align="center">
  <img src="docs/readme/typing.svg" width="80%" alt="Sentinel öne çıkanlar">
</p>

<p align="center">
  <b>Merkezi sistem izleme, akıllı günlük araması ve anomali tespit platformu</b><br>
  Her bilgisayara kurulan hafif bir ajan donanım, süreç, ağ, güvenlik ve günlük verisini toplar; merkezi sunucu bu veriyi
  değerlendirir, tehditleri saniyeler içinde tek panelde gösterir ve günlük metinlerini BM25 ile ilgiye göre sıralayarak aratır.
</p>

<p align="center">
  <a href="#kurulum"><b>🚀 Kurulum</b></a> &nbsp;•&nbsp;
  <a href="#degerlendirme"><b>🎓 Değerlendirme Rehberi</b></a> &nbsp;•&nbsp;
  <a href="#depo"><b>🛡️ Neden Yeni Depo</b></a> &nbsp;•&nbsp;
  <a href="#surec"><b>📅 Nasıl Hazırlandı</b></a> &nbsp;•&nbsp;
  <a href="#mimari"><b>🏗️ Mimari</b></a> &nbsp;•&nbsp;
  <a href="#ekran"><b>🖥️ Ekranlar</b></a> &nbsp;•&nbsp;
  <a href="#kurallar"><b>🎯 Tespit Kuralları</b></a> &nbsp;•&nbsp;
  <a href="docs/RAPOR.md"><b>📄 Teknik Rapor</b></a> (<a href="docs/RAPOR.pdf">PDF</a>) &nbsp;•&nbsp;
  <a href="CHANGELOG.md"><b>🆕 Sürüm Notları</b></a> &nbsp;•&nbsp;
  <a href="docs/KULLANIM_KILAVUZU.md"><b>📘 Kılavuz</b></a> &nbsp;•&nbsp;
  <a href="docs/TESLIM.md"><b>📦 Teslim</b></a>
</p>

<p align="center">
  <img src="docs/readme/stats.svg" width="100%" alt="Sentinel istatistikleri">
</p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="kurulum"></a>

## 🚀 Kurulum ve Çalıştırma

Aşağıdaki adımlar boş bir bilgisayarda baştan sona yeterlidir. **Veritabanı, Docker veya Node.js kurmanız gerekmez.**

### 1. Ön koşullar

| Gereksinim | Sürüm | Açıklama |
| --- | --- | --- |
| Python | 3.11, 3.12, 3.13 veya 3.14 (64 bit) | [python.org/downloads](https://www.python.org/downloads/). Windows kurulumunda "Add python.exe to PATH" seçilmelidir |
| Git | güncel bir sürüm | [git-scm.com](https://git-scm.com/downloads) |
| İşletim sistemi | Windows 10/11, macOS, Linux (glibc 2.28 ve üzeri) | |
| Ek sistem bağımlılığı | yok | PostgreSQL programları `requirements.txt` ile birlikte iner |

İsteğe bağlı: kurulu bir PostgreSQL (14 ve üzeri) varsa o kullanılır; Docker yalnızca Elasticsearch, Kibana ve Grafana için;
Node.js yalnızca panelin kodu değiştirilecekse gerekir (hazır derlemesi `web/dist` içindedir).

### 2. Kurulum

**Depoyu klonlayın**

```bash
git clone https://github.com/mach2furkan/sentinel.git
cd sentinel
```

**Sanal ortam oluşturun ve etkinleştirin**

Önce sürümü denetleyin: `python3 --version` (Windows: `python --version`) 3.11 veya üzerini göstermelidir. Daha eskiyse (macOS ile gelen
`python3` çoğunlukla 3.9'dur) aşağıda `python3` yerine kurduğunuz sürümü yazın, örneğin `python3.12`.

Linux ve macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Bağımlılıkları kurun**

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**Ortam değişkenleri (isteğe bağlı)**

```bash
cp .env.example .env
```

Bu adım atlanabilir: `.env` yoksa `run.py` onu oluşturur. Dosyadaki `degistirin-` ile başlayan örnek gizli değerlerin yerine her
iki durumda da ilk çalıştırmada rastgele değerler yazılır. `.env` depoya eklenmez.

### 3. Veri ve model hazırlığı

Gerekmez. İndirilecek veri kümesi veya eğitilmiş model yoktur; arama deneyinin etiketli günlükleri (500 KB) depodadır. Veritabanı tabloları ilk açılışta kendiliğinden oluşur; panel bu
bilgisayardaki ajanın gönderdiği gerçek ölçümleri gösterir. Diğer deneyler kendi verisini sabit tohum değerleriyle üretir.

### 4. Çalıştırma

```bash
python run.py
```

**Beklenen çıktı** (parola her kurulumda farklıdır):

```text
[sentinel] .env dosyası .env.example üzerinden oluşturuldu; gizli değerler rastgele üretildi.
[sentinel] Gömülü PostgreSQL hazırlanıyor (yalnızca ilk çalıştırmada).
[sentinel] PostgreSQL: pip ile kurulan gömülü sunucu kullanılıyor (veriler: .sentinel/postgres).
[sentinel] Sunucu başlatılıyor.
[sentinel] Bu bilgisayarı izleyen ajan başlatıldı.

  Yönetim paneli    http://localhost:8000
  API belgeleri     http://localhost:8000/api/docs
  Kullanıcı adı     admin
  Parola            <rastgele üretilen parola>   (.env, ilk kurulumda geçerlidir)
  Günlük dosyaları  .sentinel/logs

  Durdurmak için Ctrl+C tuşlarına basın.
```

Tarayıcıda <http://localhost:8000> adresini açın ve ekrandaki kullanıcı adı ile parolayı girin. Bu bilgisayar birkaç saniye içinde
**Bilgisayarlar** sayfasında görünür. İstatistiksel anomali kuralları taban dönemi oluştuktan sonra (yaklaşık beş dakika) devreye
girer. Durdurmak için Ctrl+C yeterlidir; veriler sonraki çalıştırmada yerindedir.

**Kurulumu denetlemek için**

```bash
python run.py --check          # ön koşulları denetler, hiçbir şey başlatmaz
python tools/smoke_run.py      # sistemi başlatır, panele girer, ajan verisini bekler ve kapatır (yaklaşık yarım dakika)
```

Bu adımların aynısı GitHub Actions'ta Windows, Linux ve macOS üzerinde, PostgreSQL kurulu olmayan boş bir sanal ortamda çalıştırılır.

<details>
<summary><b>⚙️ Diğer komutlar ve kendi PostgreSQL sunucunuz</b></summary>

| Komut | Davranış |
| --- | --- |
| `python run.py` | Sunucu, panel ve bu bilgisayarı izleyen ajan |
| `python run.py --check` | Ön koşulları denetler, hiçbir şey başlatmaz |
| `python run.py --port 8001` | Farklı port (8000 kullanımdaysa) |
| `python run.py --host 0.0.0.0` | Ağdaki diğer bilgisayarların ajanlarından bağlantı kabul eder |
| `python run.py --no-agent` | Yerel ajanı başlatmaz |
| `python run.py --docker` | Tüm bileşenleri Docker Compose ile çalıştırır |
| `python run.py --backup [DOSYA]` | Veritabanının tamamını tek dosyaya yedekler; sunucu çalışırken de kullanılabilir |
| `python run.py --restore DOSYA` | Yedeği geri yükler; onay ister, sunucu kapalı olmalıdır |

Docker Compose kurulumunda yedek sunucu kapsayıcısının içinde alınır:

```bash
docker compose exec server python -m app.archive backup /tmp/sentinel.zip
docker compose cp server:/tmp/sentinel.zip .
```

Yedek dosyası parola özetlerini ve toplanan verileri içerir; güvenli bir yerde saklanmalıdır.

PostgreSQL şu sırayla aranır: `SENTINEL_DATABASE_URL` değişkeni, bu bilgisayardaki servis (`localhost:5432`), önceki bir çalıştırmanın
Docker kapsayıcısı, pip ile gelen gömülü sunucu, yeni bir Docker kapsayıcısı. Gömülü sunucu yalnızca bu bilgisayardan erişilir ve
rastgele bir parola ister. Kendi sunucunuz için `.env` dosyasına bağlantı adresini ekleyin; veritabanı yoksa oluşturulur:

```
SENTINEL_DATABASE_URL=postgresql+asyncpg://KULLANICI:PAROLA@localhost:5432/sentinel
```

</details>

### Sık karşılaşılan durumlar

| Durum | Çözüm |
| --- | --- |
| PowerShell: `running scripts is disabled on this system` | `Set-ExecutionPolicy -Scope Process Bypass` yazıp etkinleştirmeyi yineleyin (yalnızca o pencere için geçerlidir) |
| Linux: `ensurepip is not available` | `sudo apt install python3-venv` |
| `No matching distribution found` veya `Python 3.11 veya üzeri gerekli` | Yeni sürümü kurup sanal ortamı onunla oluşturun; macOS ve Linux'ta `python3.12 -m venv .venv`, Windows'ta `py -3.12 -m venv .venv` |
| `8000 numaralı port kullanımda` | `python run.py --port 8001` |
| Panelde giriş reddediliyor | Parola ilk kurulumda belirlenir; `.env` sonradan değiştirildiyse ilk parolayı kullanın |
| Diğer sorunlar | `.sentinel/logs/` içindeki `sunucu.log`, `ajan.log` ve `postgres.log` |

<a id="yapi"></a>

## 📁 Proje Yapısı

```text
sentinel/
├── README.md
├── requirements.txt      # tüm Python bağımlılıkları
├── .env.example          # ortam değişkenleri için örnek dosya
├── .gitignore
├── run.py                # ana çalıştırma dosyası
├── server/               # merkezi sunucu (FastAPI): API, tespit motoru, testleri
├── agent/                # istemci ajanı: veri toplayıcılar, testleri
├── web/                  # yönetim paneli (React) ve hazır derlemesi
├── experiments/          # deney betikleri ve ölçüm sonuçları
├── tests/                # çalıştırma betiği ve lisans testleri
├── docs/                 # teknik rapor (RAPOR.pdf), sunum, kılavuz, grafikler
├── deploy/               # Grafana ve Kibana yapılandırmaları
└── tools/                # kurulum denemesi, rapor ve ekran görüntüsü araçları
```

<details>
<summary><b>🌳 Ayrıntılı dizin ağacı</b></summary>

```
run.py                  Ana çalıştırma betiği
requirements.txt        Tüm Python bağımlılıkları
pyproject.toml          Proje tanımı, test ve biçim ayarları
LICENSE                 MIT lisansı
CHANGELOG.md            Sürüm notları
SECURITY.md             Güvenlik açığı bildirme
THIRD_PARTY_NOTICES.md  Üçüncü taraf bileşenler ve lisansları
.env.example            Ortam değişkenleri için örnek dosya
agent/                  İstemci ajanı
  sentinel_agent/
    collectors/         Ölçüm, süreç, güvenlik, bütünlük, USB, yazılım ve günlük toplayıcıları
    agent.py            Zamanlama, arabellek ve gönderim döngüsü
    client.py           Sunucuyla HTTP iletişimi ve hata sınıflandırması
    spool.py            Gönderilemeyen olayların diskte saklanması
    storage.py          Durum dosyalarının bölünmez ve yalnızca sahibine açık yazılması
    config.py           Yapılandırmanın okunması ve doğrulanması
    doctor.py           Sunucuya giden yolun adım adım denetimi
  tests/                Raporlama döngüsü, HTTP istemcisi, toplayıcılar, yapılandırma ve olay saklama testleri
  install-windows.ps1   Windows kurulum betiği
server/                 Merkezi sunucu
  app/
    api/                REST uç noktaları
    detection.py        Tespit kuralları ve risk puanı
    textsearch.py       Metin çözümleme, ters dizin, BM25, TF-IDF ve kosinüs
    logpatterns.py      Günlük kalıplarının çıkarılması ve nadirlik
    series.py           Ölçüm geçmişinin kayan penceresi ve artımlı istatistik
    history.py          Pencerelerin bellekte tutulması ve veritabanıyla eşitlenmesi
    sanitize.py         Ajan verisinin sunucuya girerken onarılması
    rules.py            Kural kataloğu, MITRE ATT&CK eşlemesi ve taktik matrisi
    posture.py          Güvenlik duruş puanı (sıkılaştırma denetimleri)
    insights.py         Uyarı kanıtı, kimlik doğrulama izleme, kural etkinliği, zaman çizelgesi
    ops.py              Erişilebilirlik, kapasite tahmini, süreç geçmişi, temel durum sapması, oturumlar
    fleet.py            Filo geneli sorgular: tehdit avı, envanterler, bağlantı haritası, risk eğilimi, müdahale süreleri
    mutes.py            Kuralların süreli susturulması
    audit.py            Yönetici işlem kaydı ve özet zinciri
    readiness.py        Kurulum denetimi ve hazırlık puanı
    duty.py             Nöbet çizelgesi, haftalık rapor, toplu kesinti
    clock.py            Kurulumun saat dilimi
    notifier.py         Webhook, e-posta ve syslog bildirimleri, gönderim sonuçları
    alerting.py         Sessiz saatler, yükseltme ve kendiliğinden vaka
    upkeep.py           Günlük veritabanı yedeği ve işlem kaydı mührü
    estate.py           Varlık önceliği, müdahale eğilimi ve eşik önerileri
    network.py          Panelin ağ kısıtlaması
    software_policy.py  Yasak program ve en düşük sürüm kuralları
    exports.py          CycloneDX, STIX, ATT&CK Navigator, iCalendar ve vaka belgesi
    passwords.py        Parola ilkesi
    privacy.py          Kişisel veri envanteri, veri kopyası ve anonimleştirme
    archive.py          Veritabanı yedeği ve geri yükleme
    automation.py       Özel kurallar, göstergeler, eşik profilleri ve bakım planları
    governance.py       Müdahale hedefleri, kural isabeti, uyumluluk, yönetici özeti, günlük özet
    playbooks.py        Müdahale kılavuzları
    policy.py           Panelden değiştirilen ilke ayarları
    software.py         Yazılım envanteri ve değişikliklerinin saptanması
    twofactor.py        İki adımlı doğrulama (TOTP) ve kurtarma kodları
    telemetry.py        Prometheus ölçümleri
    middleware.py       Güvenlik başlıkları ve istek boyutu sınırı
    shipper.py          Elasticsearch log aktarımı
    models.py           Veritabanı şeması (ekleri: *_models.py)
    schema.py           Var olan veritabanının açılışta güncellenmesi
    web.py              Derlenmiş panelin API sürecinden sunulması
  tests/                Tespit motoru, kayan pencere, API, girdi onarımı, yinelenen teslim ve panel sunumu testleri
tests/                  Çalıştırma betiği testleri
web/                    Yönetim paneli (React)
  tests/                Biçim yardımcıları ve istek sarmalayıcısı testleri
  dist/                 Panelin hazır derlemesi
experiments/            Deney betikleri ve sonuçları
  validate_real.py      Tespit kurallarının bu bilgisayarın gerçek ölçümleriyle doğrulanması
  validate_resilience.py Kesinti dayanıklılığının gerçek sunucu ve gerçek ajanla ölçülmesi
  synthetic.py          Etiketli sentetik veri üreteçleri
  evaluate_detection.py Tespit yöntemlerinin değerlendirilmesi
  evaluate_retrieval.py Arama, benzerlik ve kalıp çıkarmanın değerlendirilmesi
  data/loghub/          Etiketli gerçek günlükler (LogHub)
  benchmark_ingest.py   Veri kabul yük testi
  load_payloads.py      Yük testinin istek gövdeleri
  results/              Ölçüm sonuçları (JSON)
docs/
  GELISTIRME_SURECI.md  Commit geçmişi ve Gantt çizelgesi
  RAPOR.md              Teknik proje raporu (PDF sürümü: RAPOR.pdf)
  KULLANIM_KILAVUZU.md  Panelin ekran görüntülü kullanım kılavuzu
  SUNUM.pptx            Proje sunumu
  TESLIM.md             Teslim kılavuzu: içerik, kapaklı rapor, sunum akışı
  figures/              Deney grafikleri
  screenshots/          Panel ve Grafana ekran görüntüleri (kurgusal gösterim verisiyle)
deploy/                 Grafana ve Kibana hazır yapılandırmaları
tools/                  Kurulum denemesi (smoke_run.py), ekran görüntüsü, PDF rapor ve lisans metni araçları
.github/workflows/      Sürekli tümleştirme (biçim ve tip denetimi, testler ve kapsam, kısa deneyler, panel testleri; ajan Linux, Windows ve macOS üzerinde)
docker-compose.yml      Tüm bileşenleri ayağa kaldıran tanım
```

</details>

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="degerlendirme"></a>

## 🎓 Değerlendirme rehberi

> **Sayın Hocam,**
>
> Bu depo, seçmeli ders projesi olarak hazırlanan Sentinel'in kaynak kodunu, testlerini, deneylerini ve teknik raporunu
> içerir. Aşağıdaki tablolar projeyi kısa sürede incelemeniz için hazırlanmıştır. Depo herkese açık olduğundan öğrenci
> bilgileri (ad, soyad, numara) burada yer almaz; bu deponun adresiyle birlikte, ayrıca iletilen raporun kapağındadır.
>
> Zaman ayırdığınız için teşekkür eder, saygılarımı sunarım.

**Nereden başlamalı**

| Süre | Ne yapılır | Nerede |
| --- | --- | --- |
| 3 dk | Sistemi çalışırken izlemek | [Tanıtım filmi](#film) |
| 5 dk | Problemi, yöntemi ve sonuçları okumak | [Teknik rapor, Bölüm 1](docs/RAPOR.md#1-özet) ([PDF](docs/RAPOR.pdf)) |
| 5 dk | Kendi bilgisayarında çalıştırmak | [Kurulum ve Çalıştırma](#kurulum) |
| 10 dk | Tespit yöntemlerini ve ölçümleri incelemek | [Bölüm 4](docs/RAPOR.md#4-tespit-yöntemleri-ve-kuramsal-temel), [Bölüm 6](docs/RAPOR.md#6-deneysel-çalışma) |
| 3 dk | Sürecin ve güvenlik denetiminin özeti | [Neden yeni depo](#depo), [Nasıl hazırlandı](#surec) |
| 5 dk | Kodun çekirdeğini okumak | [`detection.py`](server/app/detection.py), [`series.py`](server/app/series.py), [`agent.py`](agent/sentinel_agent/agent.py) |

**Puanlama ölçütleri ve karşılıkları**

| Ölçüt | Ağırlık | Nerede incelenir |
| --- | --- | --- |
| Teorik doğruluk ve algoritma mimarisi | %30 | [Rapor, Bölüm 4.13](docs/RAPOR.md#413-bilgi-erişimi-ve-metin-analitiği): BM25, TF-IDF, kalıp çıkarma ([`textsearch.py`](server/app/textsearch.py), [`logpatterns.py`](server/app/logpatterns.py)); [Rapor, Bölüm 4](docs/RAPOR.md#4-tespit-yöntemleri-ve-kuramsal-temel): yöntemlerin kuramsal temeli; [`detection.py`](server/app/detection.py), [`series.py`](server/app/series.py); [Mimari](#mimari) |
| Kod kalitesi ve modülerlik | %25 | [Proje Yapısı](#yapi); 641 Python ve 68 panel testi ([Testler](#testler)); `ruff` ve `mypy` denetimi |
| Deneysel başarım ve analiz | %25 | [Rapor, Bölüm 6](docs/RAPOR.md#6-deneysel-çalışma), [Deneyler](#deneyler); sonuçlar [`experiments/results`](experiments/results) içinde ve yeniden üretilebilir |
| Teknik proje raporu | %12 | [PDF](docs/RAPOR.pdf), [kaynağı](docs/RAPOR.md) |
| Demo ve sunum, arayüz | %8 | [Tanıtım filmi](#film), [sunum](docs/SUNUM.pptx), [Ekran Görüntüleri](#ekran); canlı deneme için [Kurulum](#kurulum) |

**Bilgi erişimi ve metin analitiği**

Panelde **Akıllı Arama** sayfası. Kuramı [Bölüm 4.13](docs/RAPOR.md#413-bilgi-erişimi-ve-metin-analitiği), deneyi
[Bölüm 6.8](docs/RAPOR.md#68-bilgi-erişimi-ve-metin-analitiği) içindedir; arama ve kalıp yöntemleri hazır kütüphane kullanılmadan yazılmıştır.

| Konu | Uygulama | Etiketli gerçek günlüklerde sonuç |
| --- | --- | --- |
| Ters dizin ve sıralama | BM25, iki dilli eş anlamlılarla | MAP 0,771; önceki alt dize aramasında 0,127 |
| Diller arası arama | Türkçe sorgu İngilizce kaydı bulur | Türkçe sorgularda MAP 0,690; önceki aramada 0 |
| Metin benzerliği | TF-IDF ve kosinüs | En benzer 10 kaydın %91,8'i aynı türden; rastgelede %17,5 |
| Metin gruplama | Kalıp çıkarma ve nadirlik | İkili F1 0,993 ile 0,998 |

<p align="center">
  <img src="docs/screenshots/akilli-arama.png" width="100%" alt="Akıllı Arama sayfası">
  <br><sub><b>Akıllı Arama</b> · "suspicious port connection" sorgusu "Şüpheli porta bağlantı" kaydını en üste taşır (kurgusal gösterim verisi)</sub>
</p>

**İstenenler ve karşılıkları**

Proje, tek bilgisayarda çalışan bir masaüstü uygulaması olarak önerilmiş, danışman değerlendirmesinden sonra şu
gereksinimlerle yeniden tasarlanmıştır:

| Gereksinim | Nasıl karşılandı |
| --- | --- |
| Masaüstü yerine merkezi web uygulaması | [FastAPI sunucusu](server/app) ve [React paneli](web/src) |
| İzlenen bilgisayar sayısında sınır olmaması | Ajanlar kendiliğinden kaydolur; tek sunucu süreci ölçümde yaklaşık 2200 bilgisayara yetti |
| Veri toplayıp gönderen istemci ajanı | [Windows, Linux ve macOS ajanı](agent/sentinel_agent) |
| Merkezi log toplama | İşletim sistemi günlükleri ajanla aktarılır, panelde aranır |
| Elasticsearch, Kibana ve Grafana | [Docker Compose](docker-compose.yml) ile hazır pano ve veri görünümleri |
| SQLite yerine PostgreSQL | Tüm kalıcı veri PostgreSQL'de |

**Ölçülen sonuçlar**

| Soru | Sonuç | Başlangıç yöntemi |
| --- | --- | --- |
| Yanlış alarm ne kadar azaldı? | Bilgisayar başına günde 4,8 (duyarlılık %98,3) | Klasik z skoru: 228,8 (duyarlılık %100) |
| Yavaş parola saldırısı yakalanıyor mu? | %100 | Tek pencereli kural: %19 |
| Tek sunucu süreci ne kadar istek işler? | Saniyede 440 ile 470 | İlk sürüm: 90 |
| Kesintide olay kaybolur mu? | 24 olayın 24'ü bir kez ve sırasıyla ulaştı | |
| Arama doğru kaydı öne çıkarıyor mu? | MAP 0,771 | Alt dize araması: 0,127 |

İlk iki satır etiketli sentetik veriyle, son satır etiketli gerçek günlüklerle ölçülmüştür. Yöntem ve diğer sonuçlar [Deneyler](#deneyler), sistemin yapamadıkları
[Bilinen Sınırlılıklar](#sinirliliklar) bölümündedir.

<a id="film"></a>

<p align="center">
  <a href="https://github.com/mach2furkan/sentinel/releases/download/v1.5.0/Sentinel-Tanitim-1.5-4K.mp4"><img src="docs/readme/tanitim.webp" width="100%" alt="Sentinel tanıtım filmi"></a>
  <br><a href="https://github.com/mach2furkan/sentinel/releases/download/v1.5.0/Sentinel-Tanitim-1.5-4K.mp4"><b>▶ Tanıtım filmini sesli ve 4K izle</b></a> · 3 dk 38 sn, 520 MB
  <br><sub>Film 1.5 sürümünü, Akıllı Arama ve ölçüm sonuçlarıyla birlikte gösterir. Filmdeki bilgisayarlar, kişiler ve adresler kurgudur (gösterim verisi).</sub>
</p>

## 🧾 Bir bakışta

| | |
| --- | --- |
| Ne yapar | Bilgisayarlardan ölçüm, süreç, ağ, güvenlik ve günlük verisi toplar; 79 tespit kuralıyla uyarı üretir |
| Nasıl çalıştırılır | `pip install -r requirements.txt` ve `python run.py` |
| Nerede çalışır | Sunucu: Windows, Linux, macOS (Python 3.11 ve üzeri). Ajan: Windows, Linux, macOS |
| Veri | Yalnızca gerçek ajanların gönderdiği veriler; benzetilmiş bilgisayar veya örnek veri yoktur |
| Doğrulama | 641 Python ve 68 panel testi, tip denetimi; üç işletim sisteminde çalıştırılan ajan; gerçek veriyle tespit doğrulaması |
| Lisans | [MIT](LICENSE); üçüncü taraf bileşenler [ayrı listede](THIRD_PARTY_NOTICES.md) |

<p align="center">
  <img src="docs/screenshots/genel-durum.png" width="100%" alt="Genel durum ekranı">
  <br><sub><b>Genel durum ekranı</b> · canlı WebSocket güncellemeleriyle, kurgusal gösterim verisiyle</sub>
</p>

<a id="depo"></a>

## 🛡️ Bu depo neden yeni açıldı

Sentinel önce özel (private) bir depoda geliştirildi. Teslim için depo herkese açılacağı zaman, açılan bir deponun yalnızca son
hâlini değil **bütün geçmişini** gösterdiği dikkate alındı ve geçmiş tarandı. Sonuç: parola, anahtar veya belirteç yoktu; ancak
eski commit'lerin üst verisinde ve ilk ekran görüntülerinde geliştirme ortamına ait kişisel bilgiler vardı. Sonradan silinen bir
dosya Git geçmişinde kalmaya devam ettiği için bunları yeni bir commit ile gidermek mümkün değildi.

Bu nedenle projenin son hâli, geçmişi taşınmadan bu depoya aktarıldı. Eski depo özel kalır. Geliştirme süreci gizlenmez:
commit tarihleri ve içerikleri [Nasıl hazırlandı](#surec) bölümünde verilir.

**Yayımlamadan önce yapılan denetim**

| Denetlenen | Yöntem | Sonuç |
| --- | --- | --- |
| Parola, anahtar, belirteç | Tüm commit geçmişinde bilinen anahtar biçimleri ve `.env` türü dosyalar arandı | Bulunmadı |
| Kişisel veri | Dosyalarda ad, e-posta, bilgisayar adı, seri numarası ve yerel yol arandı | Bu depodaki dosyalarda yok |
| Görseller ve belgeler | Resim, PDF ve sunum üst verileri okundu; film örnek karelerle incelendi | Yalnızca kurgusal gösterim verisi |
| Commit kimliği | GitHub'ın `noreply` adresi kullanıldı | E-posta adresi görünmez |
| Yetkilendirme | 203 API işlemi oturumsuz, tüm yönetim işlemleri izleyici hesabıyla denendi | Korumasız işlem yok |
| Bağımlılıklar | `pip-audit`, `npm audit` | Panelde açık yok; Python'da bir açık kayıt var, aşağıda |

**Denetimde bulunup 1.4.1 ile giderilenler**

| Sorun | Etkisi | Çözüm |
| --- | --- | --- |
| Canlı bağlantı oturum belirtecini adreste taşıyordu | Günlükleri okuyabilen biri açık oturumu kullanabilirdi | Belirteç alt protokol başlığında taşınır; adresteki belirteç reddedilir |
| Çıkıştan sonra canlı bağlantı açık kalıyordu | Kopyalanmış bir belirteç olayları izlemeyi sürdürebilirdi | Bağlantı çıkışta ve oturum süresi dolunca kapanır |
| Parolasız Kibana ağdaki herkese açıktı | Toplanan günlükler okunabilirdi | Yalnızca kurulduğu bilgisayardan açılır |
| Kapsayıcı imajları eskiydi | Yayımlanmış düzeltmeler eksikti | Aynı sürüm ailesinin güncel düzeltmelerine, Nginx'te kararlı sürüme geçildi |
| Windows betiği izin hatasını fark etmiyordu | Kayıt anahtarı başka kullanıcılarca okunabilirdi | İzin önce kısıtlanır, başarısız olursa kurulum durur |

**Açık kalanlar.** Deney grafiklerinin kullandığı Pillow'da düzeltmesi yayımlanmamış bir kayıt (CVE-2026-137940) vardır; sunucu
ve ajan Pillow kullanmaz. Güncellenen imajlar ve Windows betiğinin yeni hâli henüz çalıştırılarak denenmemiştir. Kurulumda
dikkat edilecekler [Güvenlik Notları](#guvenlik), sistemin sınırları [Bilinen Sınırlılıklar](#sinirliliklar) bölümündedir.

<a id="surec"></a>

## 📅 Nasıl hazırlandı

Çizelge özel depodaki 32 commit'in tarihlerinden çıkarılmıştır; **Teslim** bölümündeki işler bu depoya aktarım sırasında ve sonrasında yapılmıştır.
Çubuklar işin **kaydedildiği** günleri gösterir: commit'ler arasındaki günlerde yapılan çalışma geçmişten okunamaz.

```mermaid
gantt
    title Sentinel geliştirme süreci (Aralık 2026)
    dateFormat YYYY-MM-DD
    axisFormat %d.%m
    tickInterval 3day
    section Temel
    Ajan, sunucu ve panelin ilk kodu           :done, 2026-12-02, 1d
    section Tespit ve ölçüm
    Günlük toplama, deneyler, teknik rapor     :done, 2026-12-13, 1d
    Gerçek veriyle doğrulama, kural kataloğu   :done, 2026-12-13, 1d
    15 + 13 yeni kural, ATT&CK matrisi         :done, 2026-12-18, 1d
    section Dayanıklılık
    Veri onarımı, kesinti deneyi               :done, 2026-12-14, 1d
    Artımlı istatistik, yük testi              :done, 2026-12-14, 1d
    section Panel
    README tasarımı                            :done, 2026-12-14, 1d
    Tehdit avı, filo ve canlı görünümler       :done, 2026-12-18, 2d
    section Sürümler
    Vaka, bakım modu, iz sürme                 :done, 2026-12-27, 1d
    1.1, 1.2 ve 1.3                            :done, 2026-12-28, 1d
    1.4 ve tanıtım filmi                       :done, 2026-12-29, 1d
    section Teslim
    1.4.1 güvenlik denetimi                    :crit, 2026-12-29, 1d
    1.5 akıllı arama ve metin analitiği        :done, 2026-12-29, 1d
    Bu deponun açılması                        :milestone, 2026-12-29, 0d
```

| Tarih | Aşama | Commit |
| --- | --- | --- |
| 2 Aralık | Ajan, sunucu ve web panelinin ilk kodu | 2 |
| 13 Aralık | Günlük toplama, iki pencereli oturum kuralı, deneyler, teknik rapor, gerçek veriyle doğrulama | 6 |
| 14 Aralık | Ajan verisinin onarımı, kesinti dayanıklılığı, yinelenen teslim, artımlı istatistik, işlem kaydı zinciri, README tasarımı | 12 |
| 18-19 Aralık | 28 yeni kural, ATT&CK matrisi, güvenlik duruş puanı, tehdit avı, canlı görünümler, kapasite tahmini | 5 |
| 27 Aralık | Uyarı atama, vaka yönetimi, bakım modu, oturum kuralları, iz sürme | 1 |
| 28 Aralık | Sürüm 1.1, 1.2 ve 1.3 | 4 |
| 29 Aralık | Sürüm 1.4 ve tanıtım filmi; ardından 1.4.1 güvenlik denetimi ve bu depo; bu depoda 1.4.2, 1.5 ve yenilenen film | 2 |

Commit'lerin tamamı, saatleri ve satır sayılarıyla [Geliştirme Süreci](docs/GELISTIRME_SURECI.md) belgesindedir.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="yenilikler"></a>

## 🆕 1.4 ve 1.5 sürümlerindeki yenilikler

**1.5.0 (akıllı arama):** olay kayıtları BM25 ile ilgiye göre sıralanır, Türkçe sorgu İngilizce kayıtları bulur, benzer kayıtlar ve
nadir görülen kayıt kalıpları listelenir.

**1.4.2 (kurulum):** ayrıca PostgreSQL veya Docker kurmadan çalışır; veritabanı programları `pip` ile gelir. Kurulum adımları üç
işletim sisteminde kendiliğinden denenir.

**1.4.1 (güvenlik):** oturum belirteci artık sunucu günlüklerine düşmez, çıkış yapınca canlı bağlantı da kapanır, Kibana yalnızca
kurulduğu bilgisayardan açılır, kapsayıcı imajları güncellendi. Ayrıntılar [sürüm notlarındadır](CHANGELOG.md).

<details>
<summary><b>1.4 ile gelen 20 özellik</b></summary>

| # | Özellik | Ne işe yarar |
| --- | --- | --- |
| 1 | Kurulum denetimi | Sentinel'in kendisini puanlar: eksik kalan, neden önemli olduğu ve nasıl giderileceği |
| 2 | Destek dosyası | Yardım isterken verilecek özet; bilgisayar adı, kişi, adres ve gizli değer içermez |
| 3 | Açık oturumlar | Hesabın açık olduğu yerler listelenir, tek tek sonlandırılır; çıkış yapınca belirteç sunucuda da geçersiz olur |
| 4 | Süreli kayıt anahtarı | Süresi ve kullanım sayısı sınırlı; kaydolan bilgisayarı kendiliğinden etiketler |
| 5 | Ajan engelleme | Çalınan veya güvenilmeyen bilgisayardan veri kabul edilmez; geçmiş korunur, anahtar tek başına yenilenebilir |
| 6 | Syslog TLS | SIEM bağlantısı şifrelenir ve alıcının sertifikası doğrulanır |
| 7 | Adlı saat dilimi | Bakım, sessiz saat, özet ve nöbet yaz saati geçişlerini kendiliğinden izler |
| 8 | Kural: yayılan program | Aynı program kısa sürede birçok bilgisayara kurulursa uyarır (T1072) |
| 9 | Kural: yayılan yönetici hesabı | Aynı yeni yönetici hesabı birçok bilgisayarda belirirse kritik uyarı açar (T1136.001) |
| 10 | Toplu kesinti bildirimi | Ağ veya elektrik kesilince bilgisayar başına değil, tek ileti gider |
| 11 | Olağan gün | Bilgisayarın saatlik olağan değerleri ile bugünü aynı grafikte |
| 12 | Gruplu uyarılar | Aynı nedenden gelen uyarılar tek satırda; grup topluca ele alınır |
| 13 | Vaka birleştirme | Uyarı, not, görev ve deliller taşınır, diğer vaka açıklamasıyla kapanır |
| 14 | Olay sonrası değerlendirme | Kök neden, etki, iyi giden ve iyileştirilecek; vaka belgesine girer |
| 15 | Bilgisayar günlüğü | Donanım değişikliği, arıza ve kurulum notları bilgisayarın yanında durur |
| 16 | Nöbet çizelgesi | Ciddi uyarılar ve otomatik vakalar o anki nöbetçiye atanır |
| 17 | Haftalık rapor | Yönetici özetinin yedi günü seçilen gün ve saatte kanallara gönderilir |
| 18 | Duyuru | Tüm kullanıcıların her sayfada göreceği tek satır; süresi dolunca kalkar |
| 19 | Görünüm ve yardım | Yazı boyutu, yüksek karşıtlık, azaltılmış hareket; panelde aranabilir yardım ve terimler |
| 20 | Ajanın bağlantı denetimi | `--doctor`, panelde görünmeyen bilgisayarın sunucuya giden yolunu adım adım denetler |

</details>

Panelin kullanımı ekran görüntüleriyle [kullanım kılavuzunda](docs/KULLANIM_KILAVUZU.md), sunum dosyası
[`docs/SUNUM.pptx`](docs/SUNUM.pptx) içindedir. Önceki sürümlerde gelenler [sürüm notlarındadır](CHANGELOG.md).

<details>
<summary><b>📚 İçindekiler</b></summary>


- [🚀 Kurulum ve Çalıştırma](#kurulum)
- [📁 Proje Yapısı](#yapi)
- [🎓 Değerlendirme Rehberi](#degerlendirme)
- [🛡️ Bu Depo Neden Yeni Açıldı](#depo)
- [📅 Nasıl Hazırlandı](#surec)
- [🆕 1.4 ve 1.5 Sürümlerindeki Yenilikler](#yenilikler)
- [🐳 Tüm Bileşenlerle Çalıştırma (Docker Compose)](#docker)
- [🧪 Testler](#testler)
- [🔬 Deneyler](#deneyler)
- [🏗️ Mimari](#mimari)
- [🖥️ Ekran Görüntüleri](#ekran)
- [✨ Özellikler](#ozellikler)
- [🛰️ Ajan Kurulumu](#ajan)
- [🛠️ Geliştirme Ortamı](#gelistirme)
- [🎯 Tespit Kuralları](#kurallar)
- [📊 Loglama ve Görselleştirme](#loglama)
- [🔌 API](#api)
- [🔐 Güvenlik Notları](#guvenlik)
- [✅ Doğrulama Durumu](#dogrulama)
- [⚠️ Bilinen Sınırlılıklar](#sinirliliklar)
- [⚖️ Lisans](#lisans)

</details>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="docker"></a>

## 🐳 Tüm Bileşenlerle Çalıştırma (Docker Compose)

Elasticsearch, Kibana ve Grafana dahil tüm bileşenler Docker Compose ile çalışır. Gereksinimler: Docker Engine,
Docker Compose eklentisi ve en az 4 GB boş bellek.

```bash
python run.py --docker
```

Komut `.env` dosyasını hazırlar, `docker compose up -d --build` çalıştırır, sunucunun hazır olmasını bekler ve
bu bilgisayarı izleyen ajanı başlatır. Aynı işlem elle de yapılabilir:

```bash
cp .env.example .env                 # tüm örnek değerleri değiştirin
docker compose up -d --build
```

| Servis | Adres | Giriş |
| --- | --- | --- |
| Sentinel paneli | http://localhost:8080 | `.env` içindeki yönetici hesabı |
| Kibana | http://localhost:5601 | Kimlik doğrulama kapalı; yalnızca kurulduğu bilgisayardan açılır |
| Grafana | http://localhost:3000 | `admin` / `GRAFANA_ADMIN_PASSWORD` |
| API belgeleri | http://localhost:8080/api/docs | |

Grafana'da "Sentinel Genel Durum" panosu ve iki veri kaynağı, Kibana'da `sentinel-events-*` ve
`sentinel-metrics-*` veri görünümleri kendiliğinden oluşturulur. Servisleri kapatmak için `docker compose down`
komutu kullanılır.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="testler"></a>

## 🧪 Testler

```bash
python -m pytest
```

Komut depo kök dizininden çalıştırılır; sunucu, ajan ve çalıştırma betiği testlerinin tamamını (641 test)
kapsar; sunucu ve ajan kodunun yaklaşık %95'ini çalıştırır. API testleri gerçek bir PostgreSQL veritabanı kullanır: adres `SENTINEL_TEST_DATABASE_URL`
değişkeninden okunur (varsayılan `postgresql+asyncpg://localhost:5432/sentinel_test`), veritabanı yoksa
oluşturulur ve her çalıştırmada sıfırlanır. Kurulu bir PostgreSQL yoksa testler için ayrı bir gömülü sunucu başlatılır;
tespit motoru ve ajan testleri veritabanı gerektirmez.

Kod biçimi, olası hatalar ve tipler için (araçlar `pip install ruff mypy` ile kurulur):

```bash
ruff check .
mypy
```

Testlerin kodun ne kadarını çalıştırdığını görmek için:

```bash
python -m pytest --cov
```

Web panelinin testleri (Node.js 24 veya üzeri; ek paket gerektirmez):

```bash
cd web
npm test
```

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="deneyler"></a>

## 🔬 Deneyler

Tespit kuralları bu bilgisayarın gerçek ölçümleriyle doğrulanmış, parametre taramaları etiketli sentetik veriyle,
sunucunun kapasitesi yük testiyle ölçülmüştür. Sentetik veri yalnızca deney betiklerinde kullanılır; çalışan
sistemde ve panelde yer almaz.
Sonuçların tamamı ve yorumu [teknik raporun altıncı bölümündedir](docs/RAPOR.md#6-deneysel-çalışma).

```bash
# Gerçek veri doğrulaması: ajanın toplayıcılarını bu bilgisayarda çalıştırır, gerçek yük oluşturur (20 dakika)
python experiments/validate_real.py

# Tespit yöntemleri: veritabanı gerekmez, yaklaşık bir buçuk dakika sürer
python experiments/evaluate_detection.py

# Arama, benzerlik ve kalıp çıkarma: etiketli gerçek günlüklerle, veritabanı gerekmez, birkaç saniye sürer
python experiments/evaluate_retrieval.py

# Veri kabul yük testi: gerçek sunucu ve PostgreSQL ile, yaklaşık bir buçuk dakika sürer
python experiments/benchmark_ingest.py

# Aynı yük testi, geçmiş penceresi kapalıyken (karşılaştırma için; sonuç ayrı dosyaya yazılır)
python experiments/benchmark_ingest.py --history-cache-hosts 0 --no-figures --output experiments/results/ingest-before-window.json

# Kesinti dayanıklılığı: gerçek sunucu ve gerçek ajan, yaklaşık dokuz dakika sürer
python experiments/validate_resilience.py
```

Betikler üretimdeki tespit fonksiyonlarını doğrudan çağırır, tohum değerleri sabittir. Sonuçlar
`experiments/results/` dizinine JSON olarak, grafikler `docs/figures/` dizinine yazılır. Yük testi kendi sunucu
sürecini `SENTINEL_BENCH_DATABASE_URL` ile belirtilen ayrı bir veritabanında başlatır (varsayılan
`postgresql+asyncpg://localhost:5432/sentinel_bench`, kurulu PostgreSQL yoksa gömülü sunucu); bu veritabanı her çalıştırmada sıfırlanır.

Varsayılan ayarlarda özet sonuçlar:

| Ölçüm | Sonuç |
| --- | --- |
| Gerçek veri doğrulaması | Oluşturulan 6 gerçek yükün 6'sı 15 ile 20 saniyede yakalandı; yük dışındaki 12 dakikada alarm yok |
| Anomali tespiti, üretimdeki yöntem | Duyarlılık %98,3, kesinlik %78,7, bilgisayar başına günde 4,8 yanlış alarm |
| Anomali tespiti, klasik z skoru | Duyarlılık %100, kesinlik %7,3, bilgisayar başına günde 228,8 yanlış alarm |
| Parola tahmin saldırısı, iki pencereli kural | Hızlı, orta ve yavaş saldırılarda duyarlılık %100; 100 bilgisayar-günde 0,7 yanlış uyarı |
| Parola tahmin saldırısı, tek pencereli kural | Yavaş saldırıda duyarlılık %19; 100 bilgisayar-günde 14,7 yanlış uyarı |
| Günlük araması, BM25 ve eş anlam | MAP 0,771; önceki alt dize aramasında 0,127 (40 sorgu, 1982 gerçek kayıt) |
| Veri kabulü, tek sunucu süreci | 440 ile 470 istek/sn; beş saniyelik aralıkla yaklaşık 2200 bilgisayar. Yanıt süresi geçmiş uzunluğundan bağımsız (ortanca 4 ms) |
| Kayan pencerenin etkisi, aynı oturumda art arda | Pencere kapalıyken 205 istek/sn, açıkken 440 ile 470 istek/sn; tespit deneyinin sonuçları değişmedi |
| Kesinti dayanıklılığı, gerçek sunucu ve ajan | 120 saniyelik sunucu kesintisinde ve ajanın kesinti sırasında öldürülmesinde olay kaybı, yinelenme ve sıra bozulması yok; olaylar sunucu döndükten 13,8 saniye sonra ulaştı |
| Yanıtı kaybolan raporlar, gerçek sunucu ve ajan | Sunucunun işlediği ama yanıtı ajana ulaşmayan 3 raporun yeniden gönderilmesinde 8 olay kopyasının 8'i tanındı; her olay bir kez saklandı |

<details>
<summary><b>📈 Deney grafikleri</b></summary>

<table>
<tr><td align="center" width="50%"><img src="docs/figures/gercek-veri-dogrulama.png" alt="Gerçek veri doğrulaması"><br><sub>Gerçek veri doğrulaması</sub></td><td align="center" width="50%"><img src="docs/figures/anomali-esik-taramasi.png" alt="Anomali eşik taraması"><br><sub>Anomali eşik taraması</sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/figures/oturum-acma-kurali.png" alt="Oturum açma kuralı"><br><sub>Oturum açma kuralı</sub></td><td align="center" width="50%"><img src="docs/figures/surekli-esik-kurali.png" alt="Sürekli eşik kuralı"><br><sub>Sürekli eşik kuralı</sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/figures/veri-kabul-yuk-testi.png" alt="Veri kabul yük testi"><br><sub>Veri kabul yük testi</sub></td><td align="center" width="50%"><img src="docs/figures/gecmis-uzunlugu-etkisi.png" alt="Geçmiş uzunluğunun etkisi"><br><sub>Geçmiş uzunluğunun etkisi</sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/figures/arama-yontemleri.png" alt="Arama yöntemleri"><br><sub>Arama yöntemleri</sub></td><td align="center" width="50%"><img src="docs/figures/gunluk-kaliplari.png" alt="Günlük kalıpları"><br><sub>Günlük kalıpları</sub></td></tr>
</table>

</details>

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="mimari"></a>

## 🏗️ Mimari

<p align="center"><img src="docs/readme/architecture.svg" width="100%" alt="Sentinel mimarisi"></p>

<details>
<summary><b>🧭 Mermaid akış diyagramı</b></summary>

```mermaid
flowchart LR
    subgraph Istemciler["İzlenen bilgisayarlar"]
        A1["Sentinel Ajanı<br/>Windows"]
        A2["Sentinel Ajanı<br/>Windows"]
        A3["Sentinel Ajanı<br/>Linux / macOS"]
    end

    subgraph Merkez["Merkezi sunucu"]
        N["Nginx<br/>web arayüzü + ters vekil"]
        S["Sentinel API<br/>FastAPI"]
        D["Tespit motoru<br/>kural + istatistik"]
        P[("PostgreSQL")]
        E[("Elasticsearch")]
        K["Kibana"]
        G["Grafana"]
    end

    U["Yönetici<br/>web tarayıcısı"]

    A1 & A2 & A3 -- "HTTPS / JSON" --> N
    N --> S
    S --> D
    S --> P
    S -- "toplu log aktarımı" --> E
    E --> K
    P --> G
    E --> G
    U -- "HTTPS + WebSocket" --> N
```

</details>

| Bileşen | Teknoloji | Görev |
| --- | --- | --- |
| Ajan (`agent/`) | Python, psutil, WMI/CIM (PowerShell) | İstemcide veri toplar, sunucuya gönderir |
| Sunucu (`server/`) | Python, FastAPI, SQLAlchemy (async) | Veri kabulü, tespit motoru, REST API, WebSocket |
| Web arayüzü (`web/`) | React, TypeScript, Vite | Yönetim paneli |
| Veritabanı | PostgreSQL 16 | Bilgisayar, ölçüm, olay ve uyarı kayıtları |
| Log altyapısı | Elasticsearch, Kibana | Merkezi log saklama, arama ve keşif |
| Panolar | Grafana | Ölçüm panoları ve uzun dönem eğilim analizi |

### Veri akışı

1. Ajan ilk çalıştırmada ortak **kayıt anahtarı** ile sunucuya kaydolur ve yalnızca kendisine ait bir erişim
   anahtarı alır. Sunucu bu anahtarın yalnızca SHA-256 özetini saklar.
2. Ajan beş saniyede bir ölçüm gönderir. Süreç ve bağlantı listeleri, güvenlik denetimi, dosya bütünlüğü,
   USB ve işletim sistemi günlüğü taramaları kendi aralıklarında aynı isteğe eklenir.
3. Sunucu gelen veriyi PostgreSQL'e yazar, tespit kurallarını çalıştırır, uyarıları açar veya kapatır ve
   bilgisayarın risk puanını günceller.
4. Olay kayıtları ve ölçümler arka planda toplu olarak Elasticsearch'e aktarılır. Elasticsearch erişilemez
   olduğunda veri kabulü durmaz; kayıtlar sınırlı bir kuyrukta bekletilir.
5. Açık paneller WebSocket üzerinden haberdar edilir ve ekran yenilenmeden güncellenir. Paneldeki her sayfa
   (genel bakış, tehdit avı, bağlantı haritası, envanterler, ATT&CK matrisi, kural kataloğu) ajanların son
   bildirdiği veriden üretilir; bir rapor geldiğinde ilgili görünümler en geç iki saniye içinde yenilenir.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="ekran"></a>

## 🖥️ Ekran Görüntüleri

Görüntüler çalışan sistemden, **gösterim verisiyle** alınmıştır: bilgisayar adları, adresler, kişiler ve olaylar kurgudur.
Gösterim verisi depoda ve kurulan sistemde yer almaz; kurduğunuz panelde yalnızca kendi ajanlarınızın verisi görünür.

<table>
<tr><td align="center" width="50%"><img src="docs/screenshots/bilgisayar-ayrinti.png" alt="Bilgisayar ayrıntısı"><br><sub><b>Bilgisayar ayrıntısı</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/uyarilar.png" alt="Uyarılar"><br><sub><b>Uyarılar</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/vaka.png" alt="Vaka ve görevleri"><br><sub><b>Vaka ve görevleri</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/yonetici-ozeti.png" alt="Yönetici özeti"><br><sub><b>Yönetici özeti</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/bilgisayarlar.png" alt="Bilgisayarlar"><br><sub><b>Bilgisayarlar</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/olaylar.png" alt="Olay kayıtları"><br><sub><b>Olay kayıtları</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/varliklar.png" alt="Varlık kaydı ve öncelik"><br><sub><b>Varlık kaydı ve öncelik</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/uyari-kurallari.png" alt="Sessiz saatler, yükseltme ve syslog"><br><sub><b>Sessiz saatler, yükseltme ve syslog</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/vaka-delilleri.png" alt="Vaka görevleri ve deliller"><br><sub><b>Vaka görevleri ve deliller</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/gunluk-bakim.png" alt="Günlük yedek ve mühür"><br><sub><b>Günlük yedek ve mühür</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/yazilim.png" alt="Yazılım envanteri"><br><sub><b>Yazılım envanteri</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/yazilim-ilkesi.png" alt="Yazılım ilkesi"><br><sub><b>Yazılım ilkesi</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/otomasyon.png" alt="Otomasyon: gösterge listesi"><br><sub><b>Otomasyon: gösterge listesi</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/mudahale-hedefleri.png" alt="Müdahale hedefleri"><br><sub><b>Müdahale hedefleri</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/uyumluluk.png" alt="Uyumluluk"><br><sub><b>Uyumluluk</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/attack-matrisi.png" alt="ATT&amp;CK matrisi"><br><sub><b>ATT&amp;CK matrisi</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/tespit-kurallari.png" alt="Tespit kuralları"><br><sub><b>Tespit kuralları</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/raporlar.png" alt="Raporlar"><br><sub><b>Raporlar</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/erisim-gizlilik.png" alt="Erişim ve gizlilik"><br><sub><b>Erişim ve gizlilik</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/islem-kaydi.png" alt="İşlem kaydı ve mühür"><br><sub><b>İşlem kaydı ve mühür</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/ayarlar.png" alt="Eşik önerileri ve eşikler"><br><sub><b>Eşik önerileri ve eşikler</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/grafana.png" alt="Grafana panosu"><br><sub><b>Grafana panosu</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/kurulum-denetimi.png" alt="Kurulum denetimi"><br><sub><b>Kurulum denetimi</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/gruplu-uyarilar.png" alt="Gruplu uyarılar"><br><sub><b>Gruplu uyarılar</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/nobet.png" alt="Nöbet çizelgesi ve vardiya devri"><br><sub><b>Nöbet çizelgesi ve vardiya devri</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/olagan-gun.png" alt="Olağan gün"><br><sub><b>Olağan gün</b></sub></td></tr>
<tr><td align="center" width="50%"><img src="docs/screenshots/kayit-anahtarlari.png" alt="Süreli kayıt anahtarları"><br><sub><b>Süreli kayıt anahtarları</b></sub></td><td align="center" width="50%"><img src="docs/screenshots/degerlendirme.png" alt="Olay sonrası değerlendirme"><br><sub><b>Olay sonrası değerlendirme</b></sub></td></tr>
</table>

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="ozellikler"></a>

## ✨ Özellikler

<details open>
<summary><b>🧩 Modül tablosu</b></summary>

| Modül | Kapsam |
| --- | --- |
| Donanım izleme | İşlemci (çekirdek bazında), bellek, takas alanı, disk birimleri, disk ve ağ hızları, sıcaklık, ekran kartı ve sıcaklığı, pil seviyesi, kesintisiz çalışma süresi, yeniden başlatmalar |
| Süreç analizi | Kaynak tüketimine göre süreç listesi, şüpheli süreç adları, geçici dizinden çalışan süreçler, sistem süreci adını taklit eden süreçler, belge uygulamasından veya web sunucusundan başlatılan komut yorumlayıcıları, çift uzantılı ve gizli dosyalar, uzaktan erişim araçları |
| Ağ güvenliği | Etkin bağlantılar, dinlenen portlar, şüpheli uzak portlar, dışa açık riskli servisler, iç ağ ve port taraması, komut yorumlayıcılarının ağ bağlantıları ve dinlediği portlar, internete SMB, internetten uzaktan erişim oturumu, engelli adres listesi, kripto madenciliği |
| Güvenlik denetimi | Güvenlik duvarı profilleri, antivirüs ve gerçek zamanlı koruma, imza yaşı, güncelleme geçmişi, başlangıç öğeleri, Kullanıcı Hesabı Denetimi (UAC), geçici dizinden çalışan başlangıç öğeleri |
| Anomali tespiti | Sürekli eşik aşımı kuralları ve son iki saatlik veriye dayalı, ardışık ölçüm şartlı z skoru analizi |
| Merkezi log toplama | Windows Olay Günlüğü, journald ve macOS günlüğünden güvenlik kayıtları; başarısız oturum açma, hesap ve grup değişiklikleri, silinen hesaplar, yönetici yetkisiyle çalıştırılan hassas komutlar, yeni servisler, temizlenen denetim günlüğü |
| Saldırı tespiti | Ani veya zamana yayılmış başarısız oturum açma denemeleri (parola tahmin ve parola püskürtme saldırıları) |
| Dosya bütünlüğü | Belirlenen dosya ve dizinlerin SHA-256 özetleriyle izlenmesi (değişiklik, ekleme, silme); tek bildirimde toplu değişikliğin ayrıca bildirilmesi |
| Harici aygıtlar | USB ve çıkarılabilir depolama aygıtlarının takılıp çıkarılmasının kaydı |
| Öngörü | Bellek ve disk kullanımının eğiliminden, eşiğe ulaşılmadan önce uyarı |
| İlişkilendirme | Aynı kaynak adresin birden çok bilgisayardaki başarısız oturum açma denemelerinin birleştirilmesi; aynı zararlı sürecin birden çok bilgisayarda görülmesi (yayılan tehdit); bir bilgisayarın uyarılarının birden çok saldırı aşamasını kapsaması (saldırı zinciri); geçici dizindeki programın internete bağlanması |
| ATT&CK matrisi | Kuralların MITRE ATT&CK taktik ve tekniklerine göre kapsamı; etkin ve son 30 günlük uyarıların saldırı aşamalarına dağılımı (panelde **ATT&CK Matrisi** sayfası) |
| Güvenlik duruş puanı | Her bilgisayar için dokuz denetimlik sıkılaştırma puanı (0-100, A-F); okunamayan denetimler puanı etkilemez; filo ortalaması ve en çok sağlanmayan denetimler Genel Bakış'ta |
| Tehdit avı | Tüm bilgisayarların güncel süreç, bağlantı, dinleme portu ve başlangıç öğelerinde tek aramayla süreç adı, dosya yolu, kullanıcı, IP adresi, port veya PID arama |
| Dış bağlantı haritası | Filonun o anda bağlı olduğu uzak adresler ve bunları paylaşan bilgisayarlar; canlı çizge, engelli adres ve izlenen port işaretleri |
| Envanterler | Dışa açık port envanteri (port başına bilgisayarlar ve süreçler) ve süreç envanteri (program başına bilgisayar sayısı, tek bilgisayarda görülen nadir programlar) |
| Süreç ağacı | Bilgisayarın süreçlerinin üst süreç ilişkisine göre ağaç görünümü |
| Risk eğilimi | Filo riskinin son 24 saati, uyarıların açılma ve kapanma zamanlarından yeniden hesaplanır |
| Müdahale süreleri | Uyarıların ortanca incelemeye alınma ve kapatılma süresi, bekleyen ve 24 saati aşan uyarılar |
| Uyarı kanıtı | Uyarı ayrıntısında kuralın baktığı ölçümün grafiği (eşik çizgisi, açılma ve kapanma anı işaretli), aynı aralıktaki olaylar ve ilişkili uyarılar |
| İnceleme notları | Yöneticinin uyarıya düştüğü notlar; uyarıyla birlikte saklanır, denetim kaydına işlenir |
| Olay raporu | Tek uyarı için yazdırılabilir rapor: kanıt grafiği, ATT&CK tekniği, olay akışı, ilişkili uyarılar ve notlar |
| Kimlik doğrulama izleme | İşletim sistemi günlüklerinden başarısız oturum açmalar: en çok hedeflenen kullanıcılar, kaynak adresler, parola püskürtme ve kaba kuvvet işaretleri |
| Kural etkinliği | Kural başına açılan uyarı, kendiliğinden ve yönetici eliyle kapanan, ortanca açık kalma süresi; sık açılıp kapanan "dalgalı" kurallar |
| Sunucu sağlığı | Sunucunun kendi ölçümleri: rapor işleme süresi (ortanca, %95), dakikadaki rapor, veritabanı boyutu, ajan gecikmeleri |
| Bilgisayar zaman çizelgesi | Uyarı açılma, incelemeye alınma, kapanma, notlar ve olaylar tek kronolojik akışta; saatlik yoğunluk çubuklarıyla |
| Canlı akış | Olayların sunucuya ulaştığı anda panele itilmesi; duraklatma, süzme, dakikadaki olay sayısı |
| Canlı duvar | Bilgisayar başına karo; her ölçümle yeniden çizilen işlemci, bellek ve ağ çizgileri, tam ekran |
| Erişilebilirlik | Bilgisayar başına veri gönderilen sürenin oranı ve 24 saat ile 14 gün arası durum şeridi |
| Kapasite tahmini | Disk ve bellek kullanımının günlük değişimi, uyarı eşiğine ve dolmaya kalan gün |
| Süreç geçmişi | Geçmişte işlemciyi ve belleği en çok kullanan programlar, zaman grafiği ve en yüksek değerleriyle |
| Temel durum sapması | Yöneticinin kaydettiği olağan duruma göre yeni ve kapanan portlar, başlangıç öğeleri, yeni programlar |
| Etkin oturumlar | Ajanın bildirdiği oturumlar; kullanıcıya ve bilgisayara göre, uzaktan açılanlar işaretli; açılan ve kapanan oturumlar olay kaydına yazılır |
| Akıllı arama | Olay kayıtlarını sorguya uygunluğuna göre sıralar (BM25); Türkçe ve İngilizce eş anlamlılar, eşleşen sözcükler, benzer kayıtlar |
| Günlük kalıpları | Kayıtları türlerine ayırır; nadir ve son 24 saatte ilk kez görülenleri öne çıkarır |
| Hızlı arama | Ctrl+K ile sayfa, bilgisayar, IP adresi, etkin uyarı ve kural araması |
| Uyarı sahipliği | Uyarının bir yöneticiye atanması, bana atananlar ve atanmamış süzgeçleri; incelemeye alınan sahipsiz uyarı alana atanır |
| Toplu uyarı işlemleri | Seçilen uyarıların tek adımda incelemeye alınması, kapatılması veya üstlenilmesi; atlananlar nedeniyle bildirilir |
| Hesap ve oturum denetimi | Rol değiştirme, parola sıfırlama ve açık oturumları sonlandırma; parola değişince eski oturumlar ve canlı bağlantılar kapanır |
| Bakım modu | Planlı çalışma süresince bir bilgisayarın uyarı üretmemesi; ölçüm ve olaylar kaydedilir, süre dolunca kendiliğinden biter |
| Oturum tabanlı tespit | Başarısız denemelerin ardından açılan oturum, yeni kaynaktan uzak oturum ve aynı hesabın birçok bilgisayara yayılması |
| Temel durum uyarıları | Temel durumda olmayan dinleme portu ve başlangıç öğesi için, fark sürdükçe açık kalan uyarı |
| Yerel hesap envanteri | Bilgisayarlardaki yerel hesaplar ve yöneticiler, hesap değişikliklerinin olay kaydı, yeni yönetici uyarısı |
| Ajan durumu | Ajan toplayıcılarının çalışma durumu, son hatası, bekleyen ve bırakılan olay sayısı; çalışmayan toplayıcı için uyarı |
| Bilgisayar etiketleri | Bilgisayarların birim, görev veya önem etiketleriyle gruplanması, listede süzülmesi ve aranması |
| Vaka yönetimi | Bir olaya ait uyarıların sorumlu, durum, not ve sonuç açıklamasıyla tek vakada izlenmesi; yazdırılabilir vaka sayfası |
| İz sürme | Bir kullanıcı hesabının veya IP adresinin filo genelinde oturum, süreç, bağlantı, başarısız deneme, olay ve uyarı izi |
| USB aygıt envanteri | Hangi harici aygıtın hangi bilgisayarlara takıldığı, birden çok bilgisayarda görülen aygıtlar |
| Dosya bütünlüğü özeti | En çok değişen izlenen dosyalar ve aynı dosyanın birden çok bilgisayarda değişip değişmediği |
| Olay ısı haritası | Olayların haftanın günü ve saate göre dağılımı, mesai dışı payı |
| Kesinti günlüğü | Bilgisayar başına bağlantı kesintilerinin başlangıcı, bitişi ve süresi |
| Vardiya devir raporu | Son 8, 12 veya 24 saatte açılan ve kapanan uyarılar, devreden işler, operatör işlemleri ve notlar; yazdırılabilir |
| Ayrıntılı olay süzgeçleri | Olayların kayıt türü, kullanıcı ve kaynak adrese göre süzülmesi; CSV dışa aktarma aynı süzgeçleri kullanır |
| Olay bağlamı | Seçilen olayın öncesinde ve sonrasında (±1 ile ±60 dakika) aynı bilgisayarda olanlar ve o sırada etkin uyarılar |
| Kayıtlı aramalar | Sık kullanılan olay aramalarının kullanıcıya göre bu tarayıcıda adlandırılıp saklanması (en fazla 20) |
| Bilgisayar raporu | Tek bilgisayarın kimlik, risk, güvenlik duruşu, 24 saatlik ölçüm, port, oturum ve sapma bilgilerini içeren yazdırılabilir rapor |
| Müdahale kılavuzları | Her kural ailesi için adım adım müdahale yolu; uyarı ayrıntısında gösterilir, tek tıklamayla vakanın görevlerine eklenir |
| Vaka görevleri | Vakadaki işlerin listesi; kimin ne zaman tamamladığı ve ilerleme çubuğu |
| Müdahale hedefleri | Önem derecesine göre incelemeye alma ve kapatma süresi hedefleri, hedefe uyum oranı, hedefi aşan etkin uyarılar |
| Kapanış nedeni ve kural isabeti | Uyarının gerçek tehdit, yanlış alarm veya beklenen etkinlik olarak kapatılması; kural başına isabet oranı ve gürültülü kurallar |
| Özel tespit kuralları | Kodu değiştirmeden, olay kaydındaki kategori, metin, kullanıcı, adres ve etikete göre kural; eşik ve zaman penceresi |
| Kuralı geçmişte deneme | Kaydedilmeden önce kuralın saklanan olaylarda kaç kez ve nerede tetikleneceğinin gösterilmesi |
| Gösterge listesi | IP adresi, ağ, SHA-256 özeti, süreç ve hesap adı göstergelerinin canlı bağlantı, süreç, oturum ve olaylarla karşılaştırılması |
| Gösterge aktarımı ve geriye dönük tarama | Çok satırlı listenin türü tanınarak eklenmesi, geçerlilik süresi; saklanan verilerde göstergenin daha önce görülüp görülmediği |
| Eşik profilleri | Bilgisayar etiketine göre (sunucu, kasa, geliştirici) farklı eşikler |
| Tekrarlayan bakım planı | Haftanın günlerine ve saatine göre kendiliğinden başlayan ve biten bakım |
| İki adımlı doğrulama | Telefon uygulamasının ürettiği kodla (TOTP) ikinci adım, tek kullanımlık kurtarma kodları; kare kod panelde çizilir, dışarı istek gitmez |
| API anahtarları | Başka sistemler için süreli ve yalnızca okuyan anahtarlar; sunucuda özeti saklanır |
| Hesap hareketleri | Kullanıcının kendi giriş geçmişi ve hatalı denemeler |
| Yazılım envanteri | Kurulu programlar, sürüm dağılımı ve yayıncı; kurulum, kaldırma ve güncellemeler olay kaydına yazılır |
| Uyumluluk | CIS Controls v8 ve ISO/IEC 27001:2022 maddelerinden ajan verisiyle ölçülebilen 14 denetim, uygun olmayan bilgisayarlar ve öneri; yazdırılabilir |
| Yazılım ilkesi | Yasak program ve izin verilen en düşük sürüm kuralları; uymayan bilgisayarda uyarı açılır, program kaldırılınca veya güncellenince kapanır |
| Yazılım malzeme listesi (SBOM) | Bilgisayarın kurulu programlarının CycloneDX 1.6 biçiminde indirilmesi |
| ATT&CK Navigator katmanı | Kural kapsamının veya uyarıların MITRE'nin Navigator aracında açılabilen dosyası |
| Gösterge paylaşımı | Gösterge listesinin CSV veya STIX 2.1 olarak dışa aktarılması |
| E-posta bildirimi | Uyarıların ve günlük özetin SMTP ile gönderilmesi; panelden deneme |
| İşlem kaydı mührü | Kaydın o anki ucunu tutan küçük dosya; sunucunun dışında saklanınca zincirin baştan yazılması ve sondan silinmesi de saptanır |
| Parola ilkesi | En az uzunluk, karışık karakter, yaygın parolaların reddi; yöneticilere iki adımlı doğrulama zorunluluğu |
| Kişisel veri araçları | Hangi kişisel verinin neden ve ne kadar saklandığı, kişinin verisinin indirilmesi, ayrılan kullanıcının anonimleştirilmesi (KVKK) |
| Takvim aktarımı | Bakım planlarının takvim uygulamalarında açılan iCalendar dosyası |
| Veritabanı yedeği | Tüm veritabanının tek komutla, özetleri denetlenerek yedeklenmesi ve bir bütün olarak geri yüklenmesi |
| Varlık kaydı | Bilgisayarın sahibi, yeri, demirbaş numarası ve kritikliği; risk ile kritikliğe göre öncelik sırası, grup özeti, uzun süredir veri göndermeyen bilgisayarların silinmesi, CSV |
| Uyarı sonrası kurallar | Sessiz saatler ve sabah özeti, ele alınmayan uyarının yükseltilmesi, ciddi uyarıda kendiliğinden vaka açılması |
| Önceki benzer uyarılar | Uyarı ayrıntısında aynı kuralın önceki uyarıları, kapanış nedenleri ve ortanca kapatma süresi |
| Delil kaydı ve vaka belgesi | Dosyanın adı, boyutu ve tarayıcıda hesaplanan SHA-256 özeti değiştirilemez biçimde saklanır; vakanın tamamı Markdown veya JSON olarak indirilir |
| Eşik önerileri ve müdahale eğilimi | Ölçümlerin %99 düzeyi ve kapanış nedenlerine göre eşik önerisi; haftalık inceleme ve kapatma süreleri |
| SIEM aktarımı | RFC 5424 syslog içinde CEF; UDP, TCP veya sertifika doğrulamalı TLS; imzalı webhook |
| Günlük bakım | Otomatik veritabanı yedeği ve denetimi, işlem kaydı mührünün bildirim kanallarına gönderilmesi |
| Ağ kısıtlaması | Panelin ve API anahtarlarının yalnızca izin verilen adres ve ağlardan kullanılması |
| Kurulum denetimi ve destek dosyası | Gizli değerler, HTTPS, iki adımlı doğrulama, bildirim, yedek, mühür, disk ve ajan sürümlerinin denetimi; 0-100 hazırlık puanı; kişisel veri içermeyen destek dosyası |
| Oturum yönetimi | Kullanıcının açık oturumları (istemci, adres, son kullanım), tek tek sonlandırma, sunucuda geçerli çıkış |
| Ajan güveni | Süreli ve sayılı kayıt anahtarları, otomatik etiket, ajan engelleme, erişim anahtarı yenileme |
| Ekip çalışması | Nöbet çizelgesi ve otomatik atama, bilgisayar günlüğü, duyuru, haftalık rapor, gruplu uyarılar |
| Vaka birleştirme ve değerlendirme | İki vakanın tek vakada toplanması; kapanan vaka için olay sonrası değerlendirme |
| Olağan gün | Son 28 günün saatlik ortalaması ve %95 düzeyi ile bugünün karşılaştırılması |
| Saat dilimi | Zamanlanan tüm işlerin adlı bir saat diliminde, yaz saati geçişleriyle çalışması |
| Yönetici özeti | 7, 30 veya 90 günün önceki dönemle karşılaştırmalı, yazdırılabilir özeti |
| Bildirim denemesi ve günlük özet | Webhook, e-posta ve syslog kanallarının panelden denenmesi, son gönderimlerin sonucu, seçilen saatte günlük özet |
| Yapılandırma yedeği | Eşik, özel kural, gösterge, profil, plan ve hedeflerin tek dosyayla indirilip geri yüklenmesi; hatalı dosya hiçbir ayarı değiştirmez |
| Saklama ve depolama | Ölçüm, olay ve kapatılmış uyarı için ayrı saklama süresi; tablo başına boyut ve büyüme |
| Hazır olma denetimi ve kısayollar | `/api/ready` veritabanıyla birlikte denetler; panelde `?` ile açılan klavye kısayolları |
| Canlı bildirimler | Açılan her uyarı panelde anında belirir; yüksek ve kritik uyarılar panel arka plandayken masaüstü bildirimi olur |
| Kural kataloğu | Tüm kuralların ayarları, tetiklenme sayıları ve MITRE ATT&CK teknikleriyle listelenmesi |
| Bildirim ve raporlama | Önem derecesine göre uyarılar, webhook bildirimi, risk puanı ve dökümü, en sık tetiklenen kurallar, dönem raporu, CSV dışa aktarma, yazdırma |
| Yönetim | Yönetici ve izleyici rolleri, ayarlanabilir eşikler, kuralların süreli susturulması, özet zinciriyle korunan yönetici işlem kaydı, açık ve koyu tema |
| İşletim | Prometheus ölçümleri, tarayıcı güvenlik başlıkları, istek boyutu sınırı, ön koşul denetimi (`run.py --check`) |
| Güvenilir teslim | Sunucu kesintisinde olayların diskte saklanması, artan aralıklarla yeniden deneme, yeniden gönderilen olayların sunucuda bir kez işlenmesi, eski veritabanının açılışta güncellenmesi |

</details>

### Canlı görünümler ve analizler

**Canlı Akış** ajanların bildirdiği olayları sunucuya ulaştığı anda WebSocket üzerinden listeler; akış duraklatılabilir, önem derecesine, kategoriye ve metne göre süzülebilir. **Canlı Duvar** her bilgisayarı bir karo olarak gösterir; karolar ajanın gönderdiği her ölçümle, sorgu yapılmadan yeniden çizilir ve tam ekran açılabilir.

**Kapasite ve Erişilebilirlik** sayfası kaydedilen ölçümlerden iki soruyu yanıtlar: her bilgisayar dönemin ne kadarında veri gönderdi ve diski ne zaman dolacak. Erişilebilirlik, sunucunun çevrimdışı saydığı sessizlik süresi (varsayılan 90 saniye) uzunluğundaki dilimlerle ölçülür; bilgisayarın kaydından önceki dilimler hesaba katılmaz. Kapasite tahmini ölçümlere uydurulan doğrunun eğimidir; 30 ölçümden veya 3 saatten az veriyle tahmin yapılmaz.

**Değişiklik İzleme** bilgisayarların yöneticinin kaydettiği temel duruma göre farkını (yeni ve kapanan dinleme portları, başlangıç öğeleri, yeni görülen programlar) ve o anda kimin nerede oturum açtığını gösterir. Bilgisayar ayrıntısındaki **Süreç Geçmişi** sekmesi geçmişte işlemciyi ve belleği hangi programların kullandığını gösterir; sunucu bunun için süreç bildirimlerinden dakikada birinin önde gelen programlarını saklar. **Ctrl+K** (macOS'ta ⌘K) her sayfadan bilgisayar, etkin uyarı ve kural araması açar.

**Filo Nabzı** son 1, 6, 12 veya 24 saatte PostgreSQL'e kaydedilen ajan ölçümlerini karşılaştırır. CPU ve bellek için 95. yüzdelik değeri, disk okuma ve yazma zirvelerini, gelen ve giden ağ hızı zirvelerini ve 60 saniyeyi aşan ölçüm aralıklarını gösterir. Boşluk sayımı için pencere içinde iki kayıt gerekir. Devam eden sessizliği değerlendirirken son veri zamanını kontrol edin.

**Bilgisayarlar** ekranında yıldızla takip listesi oluşturabilir, iki ile dört bilgisayarı yan yana karşılaştırabilir ve filtrelenmiş listeyi son sorgu zamanıyla birlikte JSON olarak indirebilirsiniz. Takip listesi kullanıcıya göre bu tarayıcıda saklanır. İndirilen dosya bilgisayar adları ve IP adreslerini içerir.

**Performans** sekmesinde seçili sürenin ilk ve ikinci yarısındaki ortalamalar, CPU ve belleğin birlikte eşiği karşıladığı zaman dilimlerinin oranı, ağ yönleri ve disk işlemlerinin dağılımı gösterilir. Oranlar zaman dilimlerinin ortalama hızlarından hesaplanır. Geçmiş sürümlerde eksik ölçüm yerine kaydedilmiş sıfırlar gerçek sıfırlardan ayırt edilemez.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="ajan"></a>

## 🛰️ Ajan Kurulumu

Kayıt anahtarı ve hazır komutlar panelde **Ayarlar > Ajan Kurulumu** sekmesinde yer alır. Ortak anahtarı dağıtmak yerine aynı
sekmeden süresi ve kullanım sayısı sınırlı bir anahtar oluşturulabilir. Erişim anahtarı yenilenen bir ajan yeniden kaydolur; o
anda süreli anahtarın süresi dolmuşsa `agent.toml` dosyasına geçerli bir kayıt anahtarı yazılmalıdır.

### Windows

Python 3.11 veya üzeri kurulu olmalıdır. `agent` klasörünü hedef bilgisayara kopyalayın ve yönetici yetkisiyle
açılmış bir PowerShell penceresinde çalıştırın:

```powershell
cd agent
powershell -ExecutionPolicy Bypass -File install-windows.ps1 -Server "http://SUNUCU:8080" -EnrollmentKey "KAYIT_ANAHTARI"
```

Betik ajanı `C:\Program Files\Sentinel Agent` altına kurar ve sistem açılışında SYSTEM hesabıyla çalışan
`SentinelAgent` adlı bir zamanlanmış görev oluşturur. Sıcaklık ve bazı güvenlik sorguları yönetici yetkisi
gerektirdiği için ajanın bu hesapla çalışması önerilir.

### Linux ve macOS

```bash
cd agent
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m sentinel_agent --server http://SUNUCU:8080 --enrollment-key KAYIT_ANAHTARI
```

Toplama aralıkları, izlenecek dosyalar ve günlük aktarımı için `agent.example.toml` dosyasını `agent.toml`
adıyla kopyalayıp düzenleyin. Sunucu adresi olarak `python run.py` ile çalışan kurulumda 8000, Docker Compose
kurulumunda 8080 portu kullanılır; ağdaki ajanların bağlanabilmesi için yerel kipte `--host 0.0.0.0` gerekir.

### Ajanın denetlenmesi

Ajanın bir bilgisayarda hangi verileri toplayabildiği, sunucuya bağlanmadan görülebilir. Komut tüm
toplayıcıları bir kez çalıştırır, özetini yazdırır ve çalışmayan toplayıcı varsa hata koduyla çıkar:

```bash
cd agent
python -m sentinel_agent --once            # --json ile toplanan verinin tamamı
```

Bilgisayar panelde görünmüyorsa sunucuya giden yol adım adım denetlenir: veri dizini, sunucu adı, port, sertifika, sunucu
sürümü, saat farkı ve ajanın kaydı. Komut kayıt yapmaz, veri göndermez:

```bash
python -m sentinel_agent --server http://SUNUCU:8080 --enrollment-key KAYIT_ANAHTARI --doctor
```

Sunucuya ulaşılamadığında olaylar bellekte bekletilir ve ajanın veri dizinindeki `events.spool.json` dosyasına
yazılır; ajan veya bilgisayar yeniden başlatılsa bile bağlantı kurulduğunda gönderilir. Yapılandırma dosyasındaki
hatalı veya bilinmeyen ayarlar ajan başlamadan, ayarın adıyla birlikte bildirilir.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="gelistirme"></a>

## 🛠️ Geliştirme Ortamı

Sunucu ve web paneli ayrı ayrı, kaynak değişikliklerini izleyerek çalıştırılabilir.
Gereksinimler: Python 3.11+, Node.js 20+, PostgreSQL 14+.

```bash
# Sunucu (depo kök dizinindeki sanal ortam etkinken)
cd server
export SENTINEL_DATABASE_URL="postgresql+asyncpg://KULLANICI@localhost:5432/sentinel"
export SENTINEL_ENROLLMENT_KEY="gelistirme-anahtari"
uvicorn app.main:app --reload --port 8000

# Web arayüzü (ayrı bir terminalde)
cd web
npm install
npm run dev          # http://localhost:5173, /api istekleri 8000 portuna yönlendirilir
```

Panelde yapılan değişikliklerin `python run.py` ile sunulan derlemeye yansıması için panel yeniden derlenir:
`python run.py --rebuild-web`.

Tablolar sunucu ilk açıldığında oluşturulur. İlk yönetici hesabı `SENTINEL_ADMIN_USERNAME` ve
`SENTINEL_ADMIN_PASSWORD` değişkenlerinden alınır (varsayılan `admin` / `admin`, yalnızca geliştirme için).

### Sunucu yapılandırması

<details>
<summary><b>⚙️ Ortam değişkenleri tablosu</b></summary>

| Değişken | Varsayılan | Açıklama |
| --- | --- | --- |
| `SENTINEL_DATABASE_URL` | yerel PostgreSQL | SQLAlchemy bağlantı adresi (`postgresql+asyncpg://`) |
| `SENTINEL_SECRET_KEY` | | Oturum belirteçlerini imzalayan anahtar |
| `SENTINEL_ENROLLMENT_KEY` | | Ajanların kayıt anahtarı |
| `SENTINEL_ELASTICSEARCH_URL` | boş | Boşsa log aktarımı kapalıdır |
| `SENTINEL_KIBANA_URL`, `SENTINEL_GRAFANA_URL` | boş | Panelde gösterilen bağlantılar |
| `SENTINEL_WEB_DIR` | boş | Derlenmiş panelin dizini; verilirse panel API süreci tarafından sunulur (`run.py` bunu kendisi ayarlar) |
| `SENTINEL_RETENTION_DAYS` | 14 | PostgreSQL'de ölçüm ve olay saklama süresi |
| `SENTINEL_OFFLINE_AFTER_SECONDS` | 90 | Bu süre veri gelmezse bilgisayar çevrimdışı sayılır |
| `SENTINEL_WEBHOOK_URL` | boş | Yeni uyarıların JSON olarak gönderileceği adres; boşsa bildirim gönderilmez |
| `SENTINEL_WEBHOOK_MIN_SEVERITY` | `high` | Bildirim gönderilecek en düşük önem derecesi |
| `SENTINEL_WEBHOOK_SECRET` | boş | Webhook iletilerini imzalayan gizli anahtar; boşsa iletiler imzasızdır |
| `SENTINEL_SMTP_HOST`, `SENTINEL_SMTP_PORT` | boş, 587 | E-posta sunucusu; sunucu, gönderen ve alıcı doluysa e-posta gönderilir |
| `SENTINEL_SMTP_SECURITY` | `starttls` | `starttls`, `tls` veya `none` |
| `SENTINEL_SMTP_USERNAME`, `SENTINEL_SMTP_PASSWORD` | boş | E-posta sunucusunun hesabı |
| `SENTINEL_SMTP_FROM`, `SENTINEL_SMTP_TO` | boş | Gönderen; virgülle ayrılmış alıcılar |
| `SENTINEL_SMTP_MIN_SEVERITY` | `high` | E-posta gönderilecek en düşük önem derecesi |
| `SENTINEL_SYSLOG_HOST`, `SENTINEL_SYSLOG_PORT` | boş, 514 | Syslog alıcısı; boşsa kapalıdır |
| `SENTINEL_SYSLOG_PROTOCOL` | `udp` | `udp`, `tcp` veya `tls` (TLS alıcıları çoğunlukla 6514 portunu dinler) |
| `SENTINEL_SYSLOG_CA` | boş | TLS alıcısının sertifikasını imzalayan kurum otoritesinin dosyası; boşsa sistemin güvendiği otoriteler kullanılır |
| `SENTINEL_SYSLOG_MIN_SEVERITY` | `low` | Syslog ile gönderilecek en düşük önem derecesi |
| `SENTINEL_BACKUP_DIR` | boş | Otomatik yedeklerin dizini; `run.py` `.sentinel/yedekler`, Docker Compose `backups` birimini kullanır |
| `SENTINEL_METRICS_TOKEN` | boş | Prometheus'un `/api/metrics` adresini okurken sunacağı anahtar; boşsa uç nokta kapalıdır |
| `SENTINEL_MAX_BODY_BYTES` | 5242880 | Sunucunun kabul ettiği en büyük istek gövdesi |
| `SENTINEL_HISTORY_CACHE_HOSTS` | 2000 | Ölçüm geçmişi bellekte tutulan bilgisayar sayısı (her biri 100 KB'nin altında); 0 verilirse geçmiş her raporda veritabanından okunur |

</details>

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="kurallar"></a>

## 🎯 Tespit Kuralları

<p align="center"><img src="docs/readme/pipeline.svg" width="100%" alt="Tespit hattı"></p>

Kurallar `server/app/detection.py` dosyasındadır. Eşikler ve izleme listeleri panelden
(**Ayarlar > Tespit Kuralları**) değiştirilebilir. Kuralların tamamı, geçerli ayarları, ilişkili MITRE ATT&CK
teknikleri ve ne sıklıkla tetiklendikleri panelin **Tespit Kuralları** sayfasında listelenir
(`server/app/rules.py`, `GET /api/rules`).

<details open>
<summary><b>📋 Kural tablosunu göster</b></summary>

| Kural | Koşul | Önem |
| --- | --- | --- |
| Yüksek işlemci / bellek | Eşik art arda N ölçüm boyunca aşılır | Orta |
| Disk doluluğu | Birim doluluğu eşiğin üzerinde (%97 ve üzeri yüksek) | Orta / Yüksek |
| Sıcaklık | En yüksek sensör değeri eşiğin üzerinde | Yüksek |
| İstatistiksel anomali | İşlemci, bellek, giden trafik veya süreç sayısı art arda N ölçüm boyunca son iki saatlik ortalamadan z skoru kadar sapar | Orta / Yüksek |
| Şüpheli süreç | Süreç adı izleme listesiyle eşleşir | Kritik |
| Geçici dizinden çalışma | Çalıştırılabilir dosya Temp dizinindedir | Orta |
| Şüpheli porta bağlantı | İzleme listesindeki bir porta dış bağlantı | Yüksek |
| Riskli servis | FTP, Telnet, RDP, VNC dışa açık dinleniyor | Orta |
| Güvenlik duvarı / antivirüs | Koruma devre dışı | Yüksek / Kritik |
| İmza ve güncelleme yaşı | Gün eşiği aşılmış | Orta |
| Yeni başlangıç öğesi | Önceki denetimde olmayan bir kayıt | Orta |
| Dosya bütünlüğü | SHA-256 özeti değişmiş, dosya silinmiş veya eklenmiş | Yüksek / Orta |
| Harici aygıt | Çıkarılabilir depolama takıldı | Düşük |
| Parola tahmin saldırısı | Kısa pencerede (10 dakikada 8) veya uzun pencerede (60 dakikada 10) eşiği aşan başarısız oturum açma | Yüksek |
| Dağıtık parola saldırısı | Aynı kaynak adres en az 3 bilgisayarda toplam 6 başarısız deneme yapar | Kritik |
| Hedef alınan hesap | Aynı hesap, adresler farklı olsa da en az 3 bilgisayarda toplam 6 başarısız denemeyle denenir | Yüksek |
| Bellek eğilimi | Bellek kullanımına uydurulan doğru, eşiğe 60 dakika içinde ulaşılacağını gösterir | Orta |
| Disk eğilimi | Doluluk oranına uydurulan doğru, birimin 24 saat içinde dolacağını gösterir | Orta / Yüksek |
| Yeni dinleme portu | Bir önceki bildirimde açık olmayan bir port dış bağlantı kabul eder | Orta |
| Saat sapması | Ajan saati sunucu saatinden 300 saniyeden fazla sapar | Orta |
| Denetim günlüğü | Güvenlik günlüğü temizlendi; denetim ilkesi değiştirildi | Kritik / Yüksek |
| Hesap ve servis değişikliği | Yeni kullanıcı hesabı, güvenlik grubuna üye ekleme, hesap kilitlenmesi, yeni sistem servisi | Orta / Yüksek |
| Ajan bağlantısı | Bilgisayardan veri alınamıyor | Yüksek |
| Ekran kartı sıcaklığı | Ekran kartı sıcaklığı eşiğin (90 °C) üzerinde | Yüksek |
| Takas alanı | Bellek kullanımı %75'in üzerindeyken takas alanı doluluğu eşiğin (%80) üzerinde | Düşük |
| Pil seviyesi | Bilgisayar pilden çalışıyor ve pil seviyesi eşiğin (%15) altında | Düşük |
| Kesintisiz çalışma süresi | Bilgisayar eşikten (60 gün) uzun süredir yeniden başlatılmamış | Düşük |
| Yeniden başlatma | Bildirilen çalışma süresi bir önceki bildirime göre gerilemiş | Düşük |
| Bilgisayar adı değişikliği | Kayıtlı ajan bilgisayar adını öncekinden farklı bildirir | Orta |
| Sistem süreci taklidi | `svchost.exe`, `lsass.exe`, `sshd` gibi bir sistem sürecinin adını taşıyan süreç sistem dizini dışından çalışır | Kritik |
| İç ağ taraması | Bir süreç iç ağdaki en az 20 farklı adresin aynı portuna bağlı | Yüksek |
| Port taraması | Bir süreç tek bir adresin en az 15 farklı portuna bağlı | Yüksek |
| Komut yorumlayıcısı bağlantısı | `bash`, `cmd`, `powershell` gibi bir komut yorumlayıcısı doğrudan ağ bağlantısı kurmuş (ters kabuk belirtisi) | Yüksek |
| Kullanıcı Hesabı Denetimi | Windows UAC devre dışı | Yüksek |
| Geçici dizinden başlangıç öğesi | Sistem açılışında çalışan öğe geçici dizindeki bir programı gösterir | Yüksek |
| Toplu dosya değişikliği | Tek bildirimde izlenen en az 10 dosya değişir, silinir veya eklenir (fidye yazılımı belirtisi) | Kritik |
| Hesap silme | Bir yerel kullanıcı hesabı silindi | Orta |
| Yönetici yetkisiyle hassas komut | `sudo` ile çalıştırılan komut izleme listesindeki bir ifadeyi içerir (örneğin `visudo`, `useradd`, `/etc/shadow`) | Orta |
| Saldırı zinciri | Bilgisayarın yüksek ve kritik uyarıları en az 3 farklı ATT&CK taktiğini kapsar | Kritik |
| Yayılan tehdit | Aynı zararlı süreç bulgusu en az 3 bilgisayarda aynı anda etkin | Kritik |
| Geçici dizinden internete bağlantı | Geçici dizinden çalışan süreç internetteki bir adrese bağlı | Kritik |
| Belge uygulamasından komut yorumlayıcısı | Word, Excel, Outlook gibi bir uygulama `cmd`, `powershell` veya kabuk başlatır | Kritik |
| Web kabuğu | `nginx`, `apache2`, `w3wp`, `php-fpm` gibi bir web sunucusu süreci komut yorumlayıcısı başlatır | Kritik |
| Çift uzantılı program | `fatura.pdf.exe` gibi belge uzantısının ardından çalıştırılabilir uzantı | Yüksek |
| Gizli dosyadan çalışan süreç | Çalıştırılabilir dosyanın adı nokta ile başlar | Yüksek |
| Uzaktan erişim aracı | Süreç adı izleme listesiyle eşleşir (AnyDesk, TeamViewer, ngrok ve benzeri) | Orta |
| İnternete SMB bağlantısı | 139 veya 445 numaralı porttan internetteki bir adrese bağlantı | Yüksek |
| İnternetten uzaktan erişim oturumu | İnternetteki bir adres RDP, VNC, Telnet veya FTP portuna bağlı | Yüksek |
| Komut yorumlayıcısı port dinliyor | Bir kabuk dış bağlantı kabul eden bir portu dinler (bind shell) | Kritik |
| Engelli adrese bağlantı | Uzak adres engelli adresler listesindeki bir adres veya ağ aralığındadır (liste başlangıçta boştur) | Kritik |
| Kripto para madenciliği | İşlemci kullanımı %70 ve üzerindeyken madencilik havuzu portuna bağlantı | Kritik |
| Denemelerin ardından oturum | Aynı hesap veya adres için uzun pencerede en az 5 başarısız denemeden sonra oturum açılır | Kritik |
| Yeni kaynaktan uzak oturum | Kullanıcı, 72 saatlik öğrenme süresinden sonra bilgisayarda ilk kez görülen bir kaynaktan uzak oturum açar | Orta |
| Oturum yayılması | Aynı hesabın aynı anda en az 3 bilgisayarda uzak oturumu vardır | Yüksek |
| Yeni yönetici hesabı | Önceki bildirimde yönetici olmayan bir hesap yönetici yetkisi taşır | Yüksek |
| Temel durum dışı port | Kaydedilen temel durumda olmayan bir port dinleniyor | Orta |
| Temel durum dışı başlangıç öğesi | Kaydedilen temel durumda olmayan bir öğe açılışta çalışıyor | Orta |
| Yasak program | Yazılım ilkesinde yasaklanan bir program kurulu | İlkeden |
| Eski sürüm | Kurulu programın sürümü ilkedeki en düşük sürümün altında | İlkeden |
| Yayılan program | Aynı program 24 saat içinde en az 3 bilgisayara yeni kurulur | Orta |
| Yayılan yönetici hesabı | Aynı adlı yeni yönetici hesabı 24 saat içinde en az 3 bilgisayarda ortaya çıkar | Kritik |
| Eski ajan | Ajanın sürümü sunucununkinden geride (düzeltme numarası sayılmaz) | Düşük |
| Kopyalanmış ajan kimliği | Bildirilen çalışma süresi iki farklı açılış zamanı arasında gidip gelir | Yüksek |
| Çalışmayan toplayıcı | Ajanın bir toplayıcısı son çalışmasında hata verdi | Orta |
| Gösterge listesiyle eşleşme | Etkin bağlantı, süreç veya oturum gösterge listesindeki bir değerle eşleşir | Göstergeden |
| Olayda gösterge | Yeni bir olay kaydı gösterge listesindeki bir değeri taşır | Göstergeden |
| Kuruma özel kural | Yöneticinin tanımladığı kuralın koşulu ve eşiği sağlanır | Kuraldan |

</details>

Yöntemlerin gerekçesi ve ölçülen başarımı [teknik raporda](docs/RAPOR.md#4-tespit-yöntemleri-ve-kuramsal-temel)
açıklanmıştır.

Bir durumu tanımlayan uyarılar (örneğin yüksek işlemci kullanımı veya kapalı güvenlik duvarı) koşul ortadan
kalktığında kendiliğinden kapanır. Bir olayı tanımlayan uyarılar (dosya değişikliği, USB, yeni başlangıç öğesi,
günlük kayıtları) bir yönetici kapatana kadar açık kalır.

**Risk puanı**, bilgisayarın açık uyarılarının ağırlıklı toplamıdır ve 100 ile sınırlandırılır:
kritik 40, yüksek 25, orta 10, düşük 4. Puanı hangi uyarının ne kadar artırdığı bilgisayar sayfasının Uyarılar
sekmesinde gösterilir.

**Susturma.** Planlı bir çalışma sırasında veya bilinen ve kabul edilen bir durum için bir kural, uyarı
ayrıntısından belirli bir süreyle (1 saat ile 7 gün arası) susturulabilir. Süre dolunca kural kendiliğinden
yeniden etkinleşir; süresiz susturma yoktur. Bir bilgisayarın tamamı, bilgisayar sayfasındaki **Bakıma Al** ile en fazla
7 gün bakım moduna alınabilir.

**İşlem kaydı.** Oturum açma, uyarı kapatma, eşik değişikliği, kullanıcı ve bilgisayar kaydı işlemleri ile
susturmalar kimin, ne zaman ve hangi adresten yaptığıyla birlikte kaydedilir (**Ayarlar > İşlem Kaydı**).

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="loglama"></a>

## 📊 Loglama ve Görselleştirme

- Olay kayıtları `sentinel-events-YYYY.AA.GG`, ölçümler `sentinel-metrics-YYYY.AA.GG` dizinlerine yazılır.
- Kibana'da **Discover** ekranından `severity: high and category: integrity` gibi sorgularla arama yapılabilir.
- Grafana panosu ölçümleri PostgreSQL'den, olay akışını Elasticsearch'ten okur.
- PostgreSQL sistemin asıl kayıt kaynağıdır; Elasticsearch arama ve uzun dönem analiz içindir.
- Her belgenin kimliği kuyruğa alındığında belirlenir; yanıtı alınamayan bir aktarım yeniden denendiğinde
  Elasticsearch'te aynı kayıt ikinci kez oluşmaz.
- Ajanların aktardığı işletim sistemi günlüğü kayıtları `category: log` ile saklanır; `details.kind` alanı
  kaydın türünü (örneğin `auth_failure`, `service_installed`) taşır.
- Yeni açılan uyarılar `SENTINEL_WEBHOOK_URL` ile verilen adrese JSON olarak gönderilebilir. Gövdedeki `text`
  alanı sohbet uygulamalarının webhook biçimiyle uyumludur; `alert` alanı uyarının tamamını taşır.
- Aynı uyarılar e-posta ile de gönderilebilir: `SENTINEL_SMTP_HOST`, `SENTINEL_SMTP_FROM` ve `SENTINEL_SMTP_TO` doldurulur;
  bağlantı türü, hesap ve en düşük önem derecesi `.env.example` dosyasında açıklanmıştır.
- Uyarılar bir SIEM'e syslog ile aktarılabilir: `SENTINEL_SYSLOG_HOST` doldurulduğunda her uyarı RFC 5424 satırı içinde CEF
  biçiminde gönderilir. Bu kanal sessiz saatlerden etkilenmez. `SENTINEL_SYSLOG_PROTOCOL=tls` bağlantıyı şifreler ve alıcının
  sertifikasını doğrular.
- `SENTINEL_WEBHOOK_SECRET` tanımlıysa her webhook iletisi imzalanır. Alıcı, gövdeyi ayrıştırmadan önce imzayı ve zamanı
  şöyle denetler:

  ```python
  import hashlib, hmac, time

  def gecerli(govde: bytes, basliklar: dict[str, str], anahtar: str) -> bool:
      zaman = basliklar["X-Sentinel-Timestamp"]
      beklenen = "sha256=" + hmac.new(anahtar.encode(), zaman.encode() + b"." + govde, hashlib.sha256).hexdigest()
      return hmac.compare_digest(beklenen, basliklar["X-Sentinel-Signature"]) and abs(time.time() - int(zaman)) < 300
  ```

- `/api/metrics` adresi bilgisayar, uyarı ve istek sayılarını Prometheus biçiminde sunar; Prometheus'ta
  `authorization: { credentials: ANAHTAR }` ayarıyla okunur.
- Elasticsearch, Kibana ve Grafana yalnızca Docker Compose kurulumunda çalışır. `python run.py` ile başlatılan
  yerel kipte log aktarımı kapalıdır; olaylar panelin Olaylar ekranında aranabilir.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="api"></a>

## 🔌 API

Sunucu bir REST API ve bir WebSocket uç noktası sunar. Etkileşimli belgeler çalışan kurulumda `/api/docs`
adresindedir. Panel uç noktaları `POST /api/auth/login` ile alınan belirteci `Authorization: Bearer` başlığında
bekler; ajan uç noktaları ajanın kendi erişim anahtarını kullanır.

<details>
<summary><b>🔎 Tüm uç noktalar</b></summary>

| Uç nokta | Görev |
| --- | --- |
| `GET /api/health` | Sunucunun durumu ve sürümü |
| `GET /api/ready` | Sunucunun veritabanıyla birlikte hazır olup olmadığı (hazır değilse 503) |
| `GET /api/auth/2fa`, `POST /api/auth/2fa/setup`, `/enable`, `/disable`, `DELETE /api/users/{id}/2fa` | İki adımlı doğrulama; başka bir kullanıcınınkini sıfırlama (yönetici) |
| `GET /api/auth/history` | Kullanıcının kendi giriş geçmişi |
| `GET/POST /api/api-keys`, `DELETE /api/api-keys/{id}` | Salt okunur API anahtarları (yönetici) |
| `GET /api/playbooks`, `GET /api/rules/quality` | Müdahale kılavuzları; kapanış nedenlerine göre kural isabeti |
| `GET /api/sla`, `PUT /api/settings/sla` | Müdahale hedeflerine uyum ve hedeflerin değiştirilmesi (yönetici) |
| `GET /api/compliance`, `GET /api/reports/executive` | Uyumluluk denetimleri ve yönetici özeti |
| `GET /api/fleet/software`, `GET /api/hosts/{id}/software` | Yazılım envanteri |
| `GET /api/system/storage`, `PUT /api/settings/retention` | Depolama kullanımı ve saklama süreleri (yönetici) |
| `GET /api/notifications`, `GET /api/notifications/digest`, `POST /api/notifications/test`, `PUT /api/settings/digest` | Bildirim gönderimleri, deneme ve günlük özet (yönetici) |
| `GET/POST /api/automation/rules`, `PUT/DELETE /api/automation/rules/{id}`, `POST /api/automation/rules/preview` | Kuruma özel kurallar ve geçmişte deneme (yazma yönetici) |
| `GET/POST /api/automation/indicators`, `POST .../import`, `GET .../scan`, `DELETE .../{id}` | Gösterge listesi, toplu aktarım ve geriye dönük tarama (yazma yönetici) |
| `GET /api/automation/profiles`, `PUT/DELETE .../{etiket}`, `GET/POST /api/automation/plans`, `PUT/DELETE .../{id}` | Etikete göre eşik profilleri ve bakım planları (yazma yönetici) |
| `GET /api/automation/indicators/export?format=csv\|stix`, `GET /api/automation/plans.ics` | Göstergelerin ve bakım planlarının dışa aktarılması |
| `GET/POST /api/software/policy`, `PUT/DELETE /api/software/policy/{id}` | Yazılım ilkesi (yazma yönetici) |
| `GET /api/hosts/{id}/sbom`, `GET /api/mitre/layer?measure=` | CycloneDX malzeme listesi; ATT&CK Navigator katmanı |
| `GET/PUT /api/settings/access` | Parola ve giriş ilkesi (yönetici) |
| `GET /api/privacy/inventory`, `GET /api/auth/data`, `GET /api/users/{id}/data`, `POST /api/users/{id}/anonymize` | Kişisel veri envanteri, kişinin kendi verisi; başkasının verisi ve anonimleştirme (yönetici) |
| `GET/POST /api/automation/backup` | Yapılandırma yedeğini alma ve geri yükleme (yönetici) |
| `GET /api/fleet/assets`, `/assets.csv`, `GET/PUT /api/hosts/{id}/asset` | Varlık kaydı ve öncelik sırası (yazma yönetici) |
| `GET /api/fleet/groups`, `GET /api/fleet/stale`, `POST /api/fleet/stale/remove` | Grup özeti; sessiz bilgisayarlar ve silinmeleri (yönetici) |
| `GET /api/alerts/{id}/history`, `GET /api/reports/response-trend`, `GET /api/thresholds/suggestions` | Önceki benzer uyarılar, haftalık müdahale eğilimi, eşik önerileri |
| `POST /api/cases/{id}/evidence`, `GET /api/cases/{id}/export?format=md\|json` | Delil kaydı (yönetici) ve vaka belgesi |
| `GET/PUT /api/settings/alerting` | Sessiz saatler, yükseltme ve kendiliğinden vaka (yazma yönetici) |
| `GET /api/system/upkeep`, `PUT /api/settings/upkeep`, `POST /api/system/backups`, `POST /api/system/backups/{ad}/check` | Günlük yedek ve mühür, hemen yedek alma, yedeği denetleme (yönetici) |
| `GET /api/system/readiness`, `GET /api/system/support` | Kurulum denetimi ve destek dosyası (yönetici) |
| `GET /api/auth/sessions`, `DELETE /api/auth/sessions/{id}`, `POST /api/auth/logout` | Kullanıcının açık oturumları, birini sonlandırma, çıkış |
| `GET/POST /api/settings/enrollment/keys`, `DELETE .../{id}` | Süreli kayıt anahtarları (yönetici) |
| `POST /api/hosts/{id}/block`, `/renew-key`, `GET /api/settings/enrollment/blocked`, `POST /api/settings/enrollment/unblock` | Ajan engelleme, anahtar yenileme, engeli kaldırma (yönetici) |
| `GET /api/agent/check` | Ajanın kendi anahtarının geçerliliği |
| `GET /api/workbench/alert-groups` | Etkin uyarıların kurala göre grupları |
| `POST /api/cases/{id}/merge`, `PUT /api/cases/{id}/review` | Vaka birleştirme; kapanan vakanın değerlendirmesi (yönetici) |
| `GET/POST /api/hosts/{id}/notes`, `DELETE .../{note_id}`, `GET /api/hosts/{id}/hourly?metric=` | Bilgisayar günlüğü (yazma yönetici); olağan gün |
| `GET/PUT /api/settings/oncall`, `/api/settings/weekly`, `/api/settings/timezone`, `/api/announcement` | Nöbet çizelgesi, haftalık rapor, saat dilimi ve duyuru (yazma yönetici) |
| `GET/PUT /api/settings/network` | Panelin ağ kısıtlaması (yönetici) |
| `POST /api/cases/{id}/tasks`, `/tasks/from-playbook`, `PATCH/DELETE /api/cases/{id}/tasks/{task_id}` | Vaka görevleri (yönetici) |
| `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/password` | Oturum açma, oturum bilgisi, parola değiştirme (diğer oturumları sonlandırır, yeni belirteç döndürür) |
| `POST /api/agent/enroll`, `POST /api/agent/ingest` | Ajan kaydı ve veri kabulü |
| `GET /api/overview` | Genel durum özeti |
| `GET /api/hosts`, `GET/PATCH/DELETE /api/hosts/{id}` | Bilgisayar listesi, ayrıntısı, düzenleme, silme |
| `GET /api/hosts/{id}/metrics`, `/processes`, `/connections`, `/security`, `/risk`, `/posture` | Bilgisayarın ölçüm geçmişi, süreçleri, bağlantıları, güvenlik denetimi, risk dökümü ve güvenlik duruş puanı |
| `GET /api/alerts`, `POST /api/alerts/{id}/acknowledge`, `POST /api/alerts/{id}/resolve` | Uyarılar, üstlenme ve kapatma |
| `GET /api/events` | Olay kayıtlarında arama ve süzme; `kind`, `user` ve `address` ile ayrıntı alanları |
| `GET /api/rules` | Kural kataloğu, geçerli ayarlar ve tetiklenme sayıları |
| `GET /api/events/search?q=`, `/api/events/{id}/similar`, `/api/events/patterns` | İlgiye göre arama, benzer kayıtlar, kayıt kalıpları |
| `GET /api/fleet/hunt?q=` | Tüm bilgisayarların güncel verisinde arama |
| `GET /api/fleet/network`, `/exposure`, `/processes` | Dış bağlantı haritası, dışa açık port envanteri, süreç envanteri |
| `GET /api/fleet/posture`, `/risk-trend`, `/response` | Filo güvenlik duruş puanı, risk eğilimi, müdahale süreleri |
| `GET /api/alerts/{id}/evidence` | Uyarının kanıtı: ölçüm serisi, eşik, aynı aralıktaki olaylar, ilişkili uyarılar, notlar |
| `GET`, `POST /api/alerts/{id}/notes` | İnceleme notları |
| `GET /api/hosts/{id}/timeline` | Bilgisayarın zaman çizelgesi |
| `GET /api/fleet/auth`, `/rule-activity` | Kimlik doğrulama izleme, kural etkinliği |
| `GET /api/fleet/recent`, `/event-rate` | Canlı görünümlerin başlangıç verisi: son dakikaların ölçümleri ve dakikadaki olay sayısı |
| `GET /api/fleet/availability`, `/capacity` | Bilgisayar başına erişilebilirlik ve disk, bellek eğilimi |
| `GET /api/hosts/{id}/process-history` | Geçmişte işlemciyi veya belleği en çok kullanan programlar |
| `GET /api/hosts/{id}/drift`, `PUT/DELETE /api/hosts/{id}/baseline`, `GET /api/fleet/drift` | Temel durum sapması; temel durumu kaydetme ve silme (yönetici) |
| `GET /api/hosts/{id}/sessions`, `GET /api/fleet/sessions` | Etkin oturumlar |
| `GET /api/search?q=` | Bilgisayar, etkin uyarı ve kurallarda hızlı arama |
| `GET /api/alerts?assignee=`, `POST /api/alerts/{id}/assign` | Sorumluya göre süzme (`me`, `none`, kullanıcı adı); uyarıyı atama (yönetici) |
| `POST /api/alerts/bulk` | En çok 200 uyarıda toplu inceleme, kapatma veya atama (yönetici) |
| `PUT/DELETE /api/hosts/{id}/maintenance`, `GET /api/fleet/maintenance` | Bakım modunu başlatma ve bitirme (yönetici); bakımdaki bilgisayarlar |
| `GET /api/hosts/{id}/accounts`, `GET /api/fleet/accounts` | Yerel hesaplar ve yönetici oldukları bilgisayarlar |
| `GET /api/hosts/{id}/agent-status`, `GET /api/fleet/agent-status` | Ajan toplayıcılarının durumu ve olay kuyruğu |
| `GET /api/workbench/tags`, `PUT /api/hosts/{id}/tags` | Bilgisayar etiketleri (değiştirme yönetici) |
| `GET/POST /api/cases`, `GET/PATCH /api/cases/{id}`, `POST /api/cases/{id}/alerts`, `DELETE /api/cases/{id}/alerts/{alert_id}`, `POST /api/cases/{id}/notes` | Vaka yönetimi (yazma işlemleri yönetici) |
| `GET /api/workbench/trace/user`, `/trace/address` | Kullanıcı ve IP adresi izi |
| `GET /api/workbench/usb`, `/integrity` | USB aygıt envanteri, dosya bütünlüğü özeti |
| `GET /api/workbench/heatmap`, `/outages`, `/handover` | Olay ısı haritası, kesinti günlüğü, vardiya devir raporu |
| `GET /api/system/health` | Sunucunun kendi ölçümleri |
| `GET /api/mitre` | Kuralların ATT&CK taktik ve tekniklerine göre matrisi, teknik başına etkin ve son 30 günlük uyarı sayıları |
| `GET/POST /api/mutes`, `DELETE /api/mutes/{id}` | Kuralların süreli susturulması |
| `GET /api/reports/summary`, `/events.csv`, `/alerts.csv` | Dönem raporu ve CSV dışa aktarma |
| `GET/PUT /api/settings/thresholds`, `GET /api/settings/enrollment` | Eşikler ve kayıt anahtarı (yönetici) |
| `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}`, `POST /api/users/{id}/revoke-sessions` | Kullanıcı yönetimi, rol ve parola değişikliği, oturumları sonlandırma (yönetici) |
| `GET /api/audit`, `GET /api/audit/verify` | Yönetici işlem kaydı ve kaydın özet zincirinin doğrulanması (yönetici) |
| `POST /api/audit/seal`, `POST /api/audit/seal/verify` | İşlem kaydı mührünün alınması ve kaydın mühürle karşılaştırılması (yönetici) |
| `GET /api/system` | Bileşen durumu ve entegrasyon bağlantıları |
| `GET /api/metrics` | Prometheus ölçümleri (`SENTINEL_METRICS_TOKEN` ile) |
| `WS /api/ws` | Panele canlı güncelleme: değişiklik bildirimi, her raporun ölçümü ve olayları. Belirteç adreste değil, `sentinel` adından sonra ikinci alt protokol olarak gönderilir |

</details>

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="guvenlik"></a>

## 🔐 Güvenlik Notları

- Üretim ortamında panel ve ajan trafiği TLS ile sunulmalıdır. Nginx önüne bir sertifika yerleştirin veya
  kurumsal ters vekili kullanın. Nginx önünde başka bir vekil varsa `web/nginx.conf` dosyasına `set_real_ip_from` ve
  `real_ip_header` ekleyin; aksi halde işlem kaydı ve ağ kısıtlaması istemcinin değil o vekilin adresini görür.
- `.env` dosyasındaki tüm varsayılan değerler değiştirilmelidir. Kayıt anahtarı sızarsa değiştirin; kayıtlı
  ajanlar kendi anahtarlarıyla çalışmaya devam eder.
- Docker Compose dosyasında Elasticsearch ve Kibana kimlik doğrulaması kapalıdır. Bu nedenle Elasticsearch portu dışarıya
  açılmaz, Kibana ise yalnızca kurulduğu bilgisayardan (`127.0.0.1`) açılır.
- Parolalar bcrypt ile, ajan anahtarları SHA-256 özetiyle saklanır. Bilinmeyen bir kullanıcı adıyla yapılan
  oturum açma denemesinde de parola özeti hesaplanır; yanıt süresi hangi kullanıcı adlarının var olduğunu
  göstermez. Art arda beş hatalı denemeden sonra aynı adres ve kullanıcı adı beş dakika bekletilir.
- Sunucu, gizli değerlerden biri depodaki örnek değerde bırakılmışsa (örneğin `.env.example` dosyası
  değiştirilmeden kopyalanmışsa) açılışta adını vererek uyarır. `python run.py` bu değerleri kendisi üretir.
- Ajanın bildirdiği veri sunucuya girerken onarılır (`server/app/sanitize.py`): veritabanının saklayamadığı
  karakterler ayıklanır, sonsuz ve tanımsız sayılar boş değere çevrilir, sütuna sığmayan metinler kısaltılır.
  Bozuk tek bir alan raporun tamamının reddedilmesine yol açmaz.
- Yönetici işlem kaydı bir özet zinciridir: her kayıt kendinden öncekinin SHA-256 özetini taşır. Sonradan
  değiştirilen veya aradan silinen bir kayıt, Ayarlar ekranındaki İşlem Kaydı sekmesinde "Bütünlüğü doğrula"
  ile saptanır. Zincir gizli anahtar kullanmaz; tablonun tamamını yeniden yazabilen birine karşı aynı sekmeden bir
  **mühür** indirilip sunucunun dışında saklanmalıdır. Kayıt sonradan mühürle karşılaştırılır. **Ayarlar > Saklama ve
  Yedek > Günlük Bakım** mührü her gün kendiliğinden bildirim kanallarına gönderir.
- Parola ilkesi (**Ayarlar > Erişim ve Gizlilik**) yaygın parolaları reddeder ve yöneticilere iki adımlı doğrulamayı
  zorunlu tutabilir; doğrulamayı açmamış yönetici, açana kadar yalnızca görüntüleyebilir.
- **Ağ kısıtlaması** paneli ve API anahtarlarını izin verilen adreslerle sınırlar; ajanları etkilemez. Kendi adresini
  içermeyen bir liste kaydedilemez. Ağ değiştiği için dışarıda kalındıysa sunucunun kurulu olduğu bilgisayardan
  `http://localhost:8000` ile girilir. Docker Compose kurulumunda kural veritabanından silinir:
  `docker compose exec postgres psql -U sentinel -c "DELETE FROM settings WHERE key = 'network'"`, ardından
  `docker compose restart server`.
- Otomatik yedekler parola özetlerini içerdiği için panelden indirilmez; sunucudaki dizinde kalır ve oradan denetlenir.
- Ajan, sunucu anahtarını ve bekleyen olayları yalnızca kendi hesabının okuyabildiği dosyalarda tutar.
- Sunucu her yanıta tarayıcı güvenlik başlıklarını (içerik güvenlik ilkesi, çerçeve içinde gösterimin
  engellenmesi, içerik türü koruması) ekler ve yapılandırılan boyutu aşan istek gövdelerini okumadan reddeder.
- İki adımlı doğrulama açık bir hesapta parola tek başına yetmez. Bir kod yalnızca bir kez kullanılabilir; gizli
  değer veritabanında `SENTINEL_SECRET_KEY` değerinden türetilen bir anahtarla maskelenmiş olarak durur.
- Her giriş sunucuda bir oturum kaydı açar. Çıkış yapıldığında veya oturum **Hesabım** sekmesinden sonlandırıldığında belirteç
  süresi dolmadan geçersiz olur ve canlı bağlantı kapanır; parola değişikliği tüm oturumları kapatır.
- Oturum belirteci hiçbir adreste yer almaz; canlı bağlantıda da başlıkta taşınır, bu yüzden erişim günlüklerine yazılmaz.
- Dört uç nokta dışında (giriş, ajan kaydı, iki sağlık denetimi) tüm API kimlik doğrulaması ister. Bir test bunu API tanımından
  okuduğu her uç noktada dener; korumasız eklenen yeni bir uç nokta testi başarısız kılar.
- Engellenen bir ajan 423 yanıtı alır ve engel kalkana kadar aralıklarla yeniden dener; veri kabul edilmez.
- API anahtarları yalnızca okuma isteklerinde ve izleyici yetkisiyle geçerlidir; değeri bir kez gösterilir.
- CSV dışa aktarmada hesap tablosunun formül sayacağı hücreler etkisizleştirilir.
- `/api/metrics` adresi yalnızca `SENTINEL_METRICS_TOKEN` ile okunabilir; anahtar tanımlı değilse kapalıdır.
- Ajan yalnızca dışa doğru bağlantı kurar; izlenen bilgisayarlarda port açmaz ve uzaktan komut çalıştırmaz.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="dogrulama"></a>

## ✅ Doğrulama Durumu

| Ne | Nasıl doğrulandı | Sonuç |
| --- | --- | --- |
| Otomatik testler | `python -m pytest`, Python 3.11, 3.12 ve 3.13 ile, gerçek PostgreSQL 16 üzerinde; kapsam eşiği %80 | 641 test geçiyor |
| Statik denetim | `ruff check .` ve `mypy` | Hatasız |
| Yetkilendirme (1.4.1) | API tanımındaki 203 işlem oturumsuz, tüm yönetim işlemleri izleyici hesabıyla çağrıldı | Oturumsuz yalnızca dört açık uç nokta yanıt verdi; izleyici hiçbir şeyi değiştiremedi |
| Canlı bağlantı (1.4.1) | Panel Chrome'da açıldı, sunucu günlüğü incelendi | Bağlantı kuruldu; panelin bağlantısı günlüğe belirteç yazmadı |
| Bağımlılık açıkları (29 Aralık 2026) | `pip-audit` ve `npm audit` | Panelde yok; Python'da yalnızca deney grafiklerinin kullandığı Pillow'da düzeltmesi yayımlanmamış bir kayıt (CVE-2026-137940) |
| Ajan toplayıcıları | `python -m sentinel_agent --once`, GitHub Actions üzerinde Linux, Windows ve macOS çalıştırıcılarında (29 Aralık 2026) | Üçünde de hatasız |
| Klonla ve çalıştır (1.4.2) | Bu belgedeki adımlar GitHub Actions'ta Linux (Python 3.11), Windows (3.12 ve 3.14) ve macOS (3.13) üzerinde uygulanır; `tools/smoke_run.py` panele girer ve ajan verisini bekler | Dördünde de başarılı |
| Docker Compose yığını | `python run.py --docker` ile altı servis, bu bilgisayarı izleyen ajanla çalıştırıldı | Panel, Kibana ve Grafana veriyi gösterdi; 1.4.1 ile güncellenen imajlarla yeniden denenmedi |
| Tespit kuralları, gerçek veri | `experiments/validate_real.py`: gerçek işlemci, süreç ve trafik yükleri | 6 yükün 6'sı 15 ile 20 saniyede yakalandı; yük dışında alarm yok |
| Kesinti dayanıklılığı | `experiments/validate_resilience.py`: gerçek sunucu ve gerçek ajan, sunucu kesintisi, ajanın öldürülmesi ve yanıtın kaybolması | Üretilen 24 olayın 24'ü sırasıyla ve bir kez ulaştı |
| Bozuk ajan verisi | Saklanamayan karakter, sonlu olmayan sayı ve yanlış türde alan içeren raporlar API testlerinde gönderilir | Tümü kabul ediliyor, bilgisayar kullanılabilir kalıyor |
| Artımlı istatistik | Kayan pencere, baştan hesaplayan liste biçimiyle aynı dizilerde karşılaştırılır; tespit deneyi değişiklikten sonra yeniden çalıştırıldı | Kurallar iki biçimden aynı bulguları üretiyor; deney sonuç dosyası değişmedi |
| İşlem kaydı zinciri | Kayıt değiştirme, silme ve zincir dışı ekleme API testlerinde veritabanına doğrudan yazılarak yapılır | Üçü de ilk uymayan kayıtla birlikte saptanıyor |
| Yinelenen teslim | Aynı raporun art arda ve eşzamanlı gönderilmesi API testlerinde; yanıtı kaybolan raporlar gerçek ajanla `experiments/validate_resilience.py` içinde | Olaylar ve uyarılar bir kez saklanıyor |
| Yeni ekranlar (1.4) | Kurgusal bir filoyla gerçek tarayıcıda kullanıldı: kurulum denetimi, süreli anahtar, ajan engelleme, oturum sonlandırma, gruplu uyarılar, nöbet, vaka birleştirme, çıkış | 34 adım başarılı, tarayıcıda hata yok |
| Bildirim kanalları | Yerel alıcılarla: webhook imzası alıcıda yeniden hesaplandı, syslog satırları UDP, TCP ve TLS ile alındı | İmzalar geçerli; tanınmayan sertifikaya sahip alıcıya satır gönderilmiyor |
| Web paneli | 68 birim testi, TypeScript denetimi ve derleme | Başarılı |

Testler, statik denetim, kısa deneyler ve panel derlemesi `.github/workflows/ci.yml` dosyasında GitHub Actions için tanımlıdır.
Her gönderimde kendiliğinden çalışır, **Actions** sekmesinden elle de başlatılabilir; sonuçlar orada herkese açıktır.

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="sinirliliklar"></a>

## ⚠️ Bilinen Sınırlılıklar

- Akıllı aramanın eş anlamlı sözlüğü elle yazılmıştır ve en yeni 20.000 kaydı kapsar; deneydeki ilgililik dereceleri tek kişinindir.
- Gerçek veri doğrulaması tek bilgisayarda ve kısa sürelidir. Parametre taramaları etiketli sentetik veriye
  dayanır; birden çok bilgisayarın bulunduğu bir kurum ağında uzun süreli ölçüm yapılmamıştır.
- Windows toplayıcıları gerçek bir Windows çalıştırıcısında denenmiştir (hesap ve yazılım toplayıcıları dışında); Windows kurulum betiği
  (zamanlanmış görev olarak kurulum) ve bir Windows istemcinin sunucuyla uzun süreli çalışması denenmemiştir.
- Ajan olayları en az bir kez teslim eder, sunucu yinelenenleri olay kimliğiyle ayıklar. Sunucu erişilebilirken
  uyarısız sonlandırılan bir ajan, son rapordan sonra topladığı olayları (en çok beş saniyelik) kaybeder.
- Süreç adı ve port listelerine dayanan kurallar yeniden adlandırma veya farklı port kullanımıyla atlatılabilir.
- Sunucu ajanın bildirdiği veriye güvenir; yönetici yetkisi ele geçirilmiş bir bilgisayarda ajan durdurulabilir
  (çevrimdışı uyarısı oluşur) veya yanıltıcı veri gönderebilir.
- Oturum kuralları hizmet hesaplarında ve ortak VPN adreslerinde yanlış alarm verebilir. Yeni kaynak kuralı yalnızca
  saklama süresi içindeki oturum olaylarını bilir.
- Bakım sırasında gerçekleşen tek seferlik olaylar kaydedilir ancak sonradan uyarıya dönüşmez; kesinti günlüğü de
  bakım veya susturma sırasındaki kesintileri göstermez.
- İz sürme, USB, dosya bütünlüğü ve ısı haritası görünümleri saklanan olaylarla (`SENTINEL_RETENTION_DAYS`) sınırlıdır.
- Yazılım ilkesi yalnızca envanterde görünen programları denetler; sürümünü bildirmeyen program için sürüm kuralı çalışmaz.
- İşlem kaydı mührü yalnızca alındığı ana kadarki kayıtları kapsar; günlük mühür açık değilse elle alınmalıdır.
- UDP ve TCP syslog şifresizdir ve UDP yanıt döndürmez; güvenilmeyen ağlarda TLS kullanılmalıdır. TLS yerel bir alıcıyla
  sınanmış, gerçek bir SIEM ürünüyle denenmemiştir.
- Otomatik yedek sunucunun kendi diskine yazılır; diskin bozulmasına karşı dizin başka bir yere kopyalanmalıdır.
- Docker Desktop (Windows, macOS) istemcilerin gerçek adresini kapsayıcıya iletmeyebilir; ağ kısıtlaması açılmadan önce
  **Ayarlar > Erişim ve Gizlilik** altında görünen adres denetlenmelidir.
- Delil kaydı dosyanın kendisini saklamaz; özet, dosyanın kayıttan sonra değişmediğini gösterir, öncesini göstermez.
- Anonimleştirme işlem kaydındaki kullanıcı adını bilerek değiştirmez; aksi halde kaydın bütünlüğü bozulurdu.
- E-posta gönderimi yerel bir deneme sunucusuyla sınanmıştır; gerçek bir e-posta sağlayıcısıyla denenmemiştir.
- Uyumluluk sayfası yalnızca ajan verisiyle ölçülebilen maddeleri gösterir; bir belgelendirme veya denetim yerine geçmez.
- Saat dilimi seçilmemişse zamanlanan işler, ayar kaydedilirkenki sabit UTC farkıyla çalışır ve yaz saatini izlemez;
  **Ayarlar > Bildirimler > Saat Dilimi** altından bir dilim seçilmelidir.
- Yayılan program kuralı kurumun kendi toplu kurulumlarında da uyarır; planlı dağıtımlardan önce kural susturulabilir.
- Kurulum denetimi, panelin önündeki bir vekilin HTTPS kullandığını yalnızca vekil `X-Forwarded-Proto` başlığını iletiyorsa görür.
- `SENTINEL_SECRET_KEY` değiştirilirse iki adımlı doğrulama yeniden kurulmalıdır. Bildirim gönderim listesi bellektedir;
  sunucu yeniden başlayınca boşalır.
- Yazılım envanterinin Windows ve Linux toplayıcıları örnek çıktılarla sınanmıştır; gerçek bir Windows bilgisayarda denenmemiştir.
- Yazılım envanteri paket yöneticisinin veya işletim sisteminin bildirdiği programları içerir; taşınabilir programlar görünmez.
- Seri numarası bildirilmeyen USB aygıtları ad ve boyuta göre gruplanır; aynı model iki aygıt ayırt edilemez.
- Windows yerel hesap toplayıcısı kayıt örnekleriyle sınanmıştır; gerçek bir Windows bilgisayarda denenmemiştir.
- Elasticsearch ve Kibana kimlik doğrulaması Docker Compose tanımında kapalıdır; TLS sonlandırması kurulumu
  yapana bırakılmıştır.

Ayrıntılı tartışma [teknik raporun yedinci bölümündedir](docs/RAPOR.md#7-sınırlılıklar).

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center"><img src="docs/readme/divider.svg" width="100%" alt=""></p>

<a id="lisans"></a>

## ⚖️ Lisans

Sentinel bir okul projesi olarak geliştirilmiştir ve [MIT lisansı](LICENSE) ile sunulur: kod, lisans metni korunarak
kullanılabilir, değiştirilebilir ve dağıtılabilir; hiçbir garanti verilmez.

Panelin derlemesine giren kitaplıkların ve yazı tiplerinin lisans metinleri `web/public/licenses.txt` dosyasındadır ve
çalışan panelde **Lisanslar** bağlantısıyla açılır. Tüm bileşenler [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
dosyasında listelenir. Kural eşlemesi MITRE ATT&CK® kullanır: © 2026 The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation.

Ajan yalnızca sahibi olduğunuz veya izlemeye yetkili olduğunuz bilgisayarlara kurulmalıdır. Kullanıcı adları ve oturum
kayıtları kişisel veridir; gerçek bir kurumda kullanmadan önce çalışanlar bilgilendirilmelidir (KVKK).

<p align="right"><a href="#top">⬆ başa dön</a></p>

<p align="center">
  <img src="docs/readme/footer.svg" width="100%" alt="">
</p>
