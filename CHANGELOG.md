# Sürüm Notları

## 1.5.0 (29 Aralık 2026)

**Bilgi erişimi ve metin analitiği**

- **Akıllı Arama** sayfası: olay kayıtları BM25 ile sorguya uygunluğuna göre sıralanır; eşleşen sözcükler gösterilir.
- Türkçe ve İngilizce eş anlamlılar: "hatalı parola denemesi" sorgusu "Failed password" kayıtlarını da bulur.
- Bir kaydın ayrıntısında ona en çok benzeyen kayıtlar (TF-IDF ve kosinüs benzerliği).
- **Kalıplar** sekmesi: kayıtlar türlerine göre gruplanır; nadir ve son 24 saatte ilk kez görülen türler öne çıkar.
- `experiments/evaluate_retrieval.py`: etiketli gerçek günlüklerle (LogHub) değerlendirme. Rapora Bölüm 4.13 ve 6.8 eklendi.
- Tanıtım filmi 1.5 sürümüyle yeniden çekildi.

**Yükseltme:** Veritabanı değişikliği yoktur. Önceki Olay Kayıtları sayfası ve süzgeçleri aynen çalışır.

## 1.4.2 (29 Aralık 2026)

**Kurulum**

- PostgreSQL veya Docker kurulu olmayan bilgisayarda da çalışır: PostgreSQL programları `requirements.txt` ile iner, `run.py`
  sunucuyu yalnızca bu bilgisayara açık olarak başlatır ve kapanırken durdurur. Kurulu PostgreSQL ve önceki Docker kapsayıcısı
  önceliklidir; var olan kurulumlar aynı veritabanını kullanmayı sürdürür.
- `.env.example` elle kopyalandığında örnek gizli değerler hata vermek yerine rastgele değerlerle değiştirilir.
- Testler ve deneyler kurulu PostgreSQL bulamazsa kendi gömülü sunucularını kullanır.
- `tools/smoke_run.py`: kurulumu bir kullanıcı gibi dener. README adımları GitHub Actions'ta Windows, Linux ve macOS üzerinde çalıştırılır.

## 1.4.1 (29 Aralık 2026)

**Güvenlik**

- Canlı bağlantının oturum belirteci adresten çıkarıldı; önceki sürümlerde sunucu ve Nginx erişim günlüklerine yazılıyordu.
- Çıkış yapıldığında veya oturumun süresi dolduğunda canlı bağlantı da kapanır.
- Docker Compose kurulumunda parolasız Kibana yalnızca kurulduğu bilgisayardan açılır.
- Kapsayıcı imajları: Elasticsearch ve Kibana 8.17.10, Grafana 11.4.8, Nginx 1.30. Nginx sürümünü bildirmez.
- Windows kurulum betiği, kayıt anahtarını içeren dosyanın iznini anahtarı yazmadan önce kısıtlar ve kısıtlayamazsa durur.
- Her uç noktanın kimlik doğrulaması istediğini ve izleyicinin hiçbir şeyi değiştiremediğini denetleyen testler.

**Yükseltme:** Açık panel sekmeleri bir kez yenilenmelidir. Eski günlüklerdeki belirteçler en geç sekiz saatte geçersiz olur.
Kibana'ya başka bir bilgisayardan erişiliyorsa önüne kimlik doğrulayan bir vekil konmalıdır.

## 1.4.0 (29 Aralık 2026)

**Güven ve erişim**

- Açık panel oturumları listelenir ve tek tek sonlandırılır; çıkış, belirteci sunucuda da geçersiz kılar.
- Süresi ve kullanım sayısı sınırlı kayıt anahtarları; kaydolan bilgisayar kendiliğinden etiketlenir.
- Ajan engelleme ve erişim anahtarını yenileme.
- Kurulum denetimi (hazırlık puanı) ve kişisel veri içermeyen destek dosyası.
- Syslog aktarımı TLS ile şifrelenebilir; alıcının sertifikası doğrulanır.

**Tespit ve bildirim**

- Yeni kural: aynı program kısa sürede birçok bilgisayara kuruldu (T1072).
- Yeni kural: aynı yeni yönetici hesabı birçok bilgisayarda (T1136.001).
- Toplu kesintide bilgisayar başına ileti yerine tek ileti.
- Haftalık rapor bildirim kanallarına gönderilebilir.
- Zamanlanan işler adlı bir saat diliminde çalışabilir ve yaz saati geçişlerini izler.

**Ekip ve inceleme**

- Nöbet çizelgesi; ciddi uyarılar ve otomatik vakalar nöbetçiye atanır.
- Aynı nedenden gelen uyarılar için gruplu görünüm ve toplu işlem.
- Vaka birleştirme ve olay sonrası değerlendirme.
- Bilgisayar günlüğü, "olağan gün" karşılaştırması ve duyuru satırı.

**Kullanım**

- Yazı boyutu, yüksek karşıtlık ve azaltılmış hareket seçenekleri.
- Panelde aranabilir yardım sayfası, ekran görüntülü kullanım kılavuzu ve sunum dosyası.
- 1.4 sürümünün tanıtım filmi (4K).
- Ajanın `--doctor` seçeneği sunucuya giden yolu adım adım denetler.

**Yükseltme:** Yeni tablolar sunucu ilk açıldığında eklenir; veri silinmez, açık oturumlar sürelerinin sonuna kadar geçerli kalır.
1.3 ajanları çalışmayı sürdürür, ancak "Ajan sürümü eski" uyarısı açılır. Sunucunun yeni bir bağımlılığı vardır (`tzdata`):
`pip install -r requirements.txt` yeniden çalıştırılmalıdır.

## 1.3.0 (28 Aralık 2026)

**Bildirim ve müdahale**

- Webhook iletileri HMAC-SHA256 ile imzalanabilir.
- Uyarılar RFC 5424 syslog satırları içinde CEF biçiminde SIEM'e gönderilebilir.
- Sessiz saatler: bildirimler bekletilir, bitişte özet gönderilir; kritik uyarılar beklemez.
- Süresinde ele alınmayan uyarılar bir kez daha bildirilir (yükseltme).
- Ciddi uyarılar, müdahale kılavuzunun adımlarıyla kendiliğinden vaka açabilir.
- Uyarı ayrıntısında aynı kuralın önceki uyarıları ve sonuçları görünür.
- Haftalık müdahale eğilimi: inceleme ve kapatma süreleri, yanlış alarm payı.

**Tespit**

- Yeni kural: hesap birçok bilgisayarda deneniyor (kaynak adres değişse de).
- Yeni kural: ajan sürümü eski.
- Yeni kural: aynı ajan kimliğini iki bilgisayar kullanıyor.
- Ölçümlere ve kapanış nedenlerine dayalı eşik önerileri.

**Varlıklar ve vakalar**

- Varlık kaydı (sahip, yer, demirbaş numarası, kritiklik) ve risk ile kritikliğe göre öncelik sırası.
- Etiketlere göre grup özeti.
- Uzun süredir veri göndermeyen bilgisayarların listelenmesi ve silinmesi.
- Vakada delil kaydı: dosyanın SHA-256 özeti tarayıcıda hesaplanır.
- Vakanın Markdown veya JSON belgesi olarak indirilmesi.

**İşletim ve güvenlik**

- Günlük otomatik veritabanı yedeği, eski yedeklerin silinmesi ve yedeğin panelden denetlenmesi.
- İşlem kaydı mührünün her gün bildirim kanallarına gönderilmesi.
- Panelin ve API anahtarlarının izin verilen ağlarla sınırlanması.
- Düzeltme: Docker kurulumunda Nginx, istemcinin gönderdiği `X-Forwarded-For` başlığını artık kendi gördüğü adresle değiştirir.
  Önceki sürümlerde istemci işlem kaydına ve giriş sınırlamasına başka bir adres yazdırabiliyordu.

**Yükseltme:** Yeni tablolar ve sütun sunucu ilk açıldığında eklenir; veri silinmez. 1.2 ve öncesi ajanlar çalışmayı sürdürür,
ancak "Ajan sürümü eski" uyarısı açılır.

## 1.2.0 (28 Aralık 2026)

- Yazılım ilkesi: yasak programlar ve en düşük sürümler.
- CycloneDX, STIX 2.1, ATT&CK Navigator ve iCalendar dışa aktarma.
- E-posta bildirimi, işlem kaydı mührü, parola ilkesi, zorunlu tutulabilen iki adımlı doğrulama.
- Kişisel veri envanteri, veri kopyası ve anonimleştirme.
- Veritabanının tek komutla yedeklenmesi ve geri yüklenmesi.
- MIT lisansı ve üçüncü taraf bildirimleri; kurgusal verili ekran görüntüleri.

## 1.1.0 (28 Aralık 2026)

- Müdahale kılavuzları, vaka görevleri, müdahale hedefleri, kapanış nedeni ve kural isabeti.
- Özel kurallar, gösterge listesi, eşik profilleri, tekrarlayan bakım planları.
- İki adımlı doğrulama, salt okunur API anahtarları, giriş geçmişi.
- Yazılım envanteri, uyumluluk sayfası, yönetici özeti, günlük özet, yapılandırma yedeği.

## 1.0.0 (Aralık 2026)

- Ajan, sunucu ve web paneli; ölçüm, süreç, ağ, güvenlik ve günlük izleme.
- Kural tabanlı ve istatistiksel tespit, ATT&CK eşlemesi, risk puanı.
- Uyarı atama, vakalar, bakım modu, canlı akış, tehdit avı, iz sürme, vardiya devri.
- Docker Compose ile Elasticsearch, Kibana ve Grafana.
