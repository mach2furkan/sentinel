# Geliştirme Süreci

Sentinel özel bir depoda geliştirilmiş, son hâli bu depoya geçmişi taşınmadan aktarılmıştır. Gerekçesi
[README'de](../README.md#depo) açıklanır. Bu belge özel depodaki commit geçmişinin dökümüdür.

- Tarih ve saatler commit kayıtlarındaki yerel saatlerdir; işin kaydedildiği anı gösterir, harcanan süreyi göstermez.
- Açıklamalar commit iletileridir. Yalnızca ilk iki ve İngilizce yazılmış iki ileti açıklayıcı Türkçe karşılığıyla verilmiştir.
- Satır sayıları hazır panel derlemesini ve kilit dosyalarını da içerir; elle yazılan kod miktarı olarak okunmamalıdır.

## Gantt çizelgesi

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

## Commit listesi

| # | Tarih | İçerik | Dosya | Satır |
| --- | --- | --- | --- | --- |
| 1 | 02.12.2026 21:11 | Deponun açılması | 1 | +2 / -0 |
| 2 | 02.12.2026 22:30 | İlk kod tabanı: ajan, sunucu ve web paneli | 82 | +10794 / -0 |
| 3 | 13.12.2026 12:34 | Teslim kosullari, gunluk toplama, deneyler ve teknik rapor | 64 | +5215 / -76 |
| 4 | 13.12.2026 14:58 | Iki pencereli oturum acma kurali, saglam taban secenegi, CI ve ekran goruntuleri | 29 | +1077 / -149 |
| 5 | 13.12.2026 15:01 | Teknik raporun PDF surumu ve uretim araci | 3 | +123 / -2 |
| 6 | 13.12.2026 16:28 | Yeni tespit kurallari, kural katalogu, isletim ozellikleri; benzetilmis veri kaldirildi | 66 | +5315 / -169 |
| 7 | 13.12.2026 17:03 | Gercek veriyle ekran goruntuleri, Windows dogrulamasi ve rapor guncellemesi | 15 | +22 / -7 |
| 8 | 13.12.2026 17:11 | README: ozet tablo, API, dogrulama durumu ve sinirliliklar bolumleri | 1 | +82 / -6 |
| 9 | 14.12.2026 08:43 | Ajan verisinin sinirda onarimi, ajan raporlama dongusu, kesinti dayaniklilik deneyi ve tip denetimi | 34 | +2263 / -170 |
| 10 | 14.12.2026 18:16 | Yinelenen teslimin ayiklanmasi, sema guncellemesi, gunluk taramasinda bosluk giderimi ve panel testleri | 25 | +1062 / -91 |
| 11 | 14.12.2026 18:26 | Gunluk tarama testi saat cozunurlugu dusuk sistemlerde de gecerli | 1 | +4 / -0 |
| 12 | 14.12.2026 18:53 | Kayan pencerede artimli istatistik, islem kaydi icin ozet zinciri ve yuk testi karsilastirmasi | 31 | +1417 / -184 |
| 13 | 14.12.2026 19:50 | README için animasyonlu banner eklendi | 1 | +1 / -0 |
| 14 | 14.12.2026 19:51 | README için animasyonlu ayırıcı eklendi | 1 | +1 / -0 |
| 15 | 14.12.2026 19:52 | README için animasyonlu alt bilgi eklendi | 1 | +1 / -0 |
| 16 | 14.12.2026 19:52 | README için animasyonlu yazı efekti eklendi | 1 | +1 / -0 |
| 17 | 14.12.2026 19:53 | README için animasyonlu tespit hattı eklendi | 1 | +1 / -0 |
| 18 | 14.12.2026 19:55 | README için animasyonlu mimari şeması eklendi | 1 | +1 / -0 |
| 19 | 14.12.2026 19:56 | README için animasyonlu istatistik kartları eklendi | 1 | +1 / -0 |
| 20 | 14.12.2026 19:58 | README animasyonlu tasarımla yenilendi | 1 | +241 / -56 |
| 21 | 18.12.2026 12:42 | 15 yeni tespit kurali: tarama, surec taklidi, ters kabuk, UAC, toplu dosya degisikligi ve donanim durumu | 14 | +622 / -19 |
| 22 | 18.12.2026 14:41 | ATT&CK matrisi, guvenlik durus puani ve 13 yeni kural: saldiri zinciri, yayilan tehdit, web kabugu, madencilik | 26 | +1225 / -52 |
| 23 | 18.12.2026 15:19 | Filo analizleri, tehdit avı ve olay raporu | 39 | +3674 / -44 |
| 24 | 18.12.2026 16:32 | Canlı filo ve bilgisayar analizleri, takip listesi, karşılaştırma ve JSON aktarımı | 25 | +571 / -38 |
| 25 | 19.12.2026 08:44 | Canli akis, canli duvar, erisilebilirlik, kapasite tahmini, surec gecmisi, temel durum sapmasi, etkin oturumlar ve hizli arama | 34 | +2886 / -36 |
| 26 | 27.12.2026 23:57 | 20 gelistirme: uyari atama, vaka yonetimi, bakim modu, oturum kurallari, hesap ve USB envanteri, iz surme, vardiya devri ve bilgisayar raporu | 79 | +8165 / -176 |
| 27 | 28.12.2026 17:18 | Surum 1.1: mudahale kilavuzlari, SLA, ozel kurallar, gosterge listesi, iki adimli dogrulama, API anahtarlari, yazilim envanteri, uyumluluk ve yonetici ozeti | 93 | +7477 / -165 |
| 28 | 28.12.2026 18:36 | README basina tanitim filmi eklendi | 2 | +6 / -0 |
| 29 | 28.12.2026 19:14 | Surum 1.2: yazilim ilkesi, SBOM, STIX ve Navigator aktarimi, e-posta bildirimi, islem kaydi muhru, parola ilkesi, KVKK araclari, veritabani yedegi, MIT lisansi ve kurgusal ekran goruntuleri | 95 | +4321 / -193 |
| 30 | 28.12.2026 22:58 | Surum 1.3: imzali webhook, syslog/SIEM, sessiz saatler, yukseltme, otomatik vaka, yedek ve muhur, varlik kaydi, delil kaydi, esik onerileri, ag kisitlamasi ve 3 yeni kural | 95 | +3801 / -124 |
| 31 | 29.12.2026 07:01 | Surum 1.4: kurulum denetimi, oturum yonetimi, sureli kayit anahtari, ajan engelleme, syslog TLS, saat dilimi, nobet, vaka birlestirme, 2 yeni kural, kullanim kilavuzu ve sunum | 111 | +4007 / -167 |
| 32 | 29.12.2026 07:26 | Surum 1.4 tanitim filmi, islem kaydinda eksik Turkce adlar ve etiket testi | 15 | +55 / -13 |

Toplam: 32 commit, +64434 / -1937 satır.

## Aktarımdan önce yapılanlar (29 Aralık 2026)

1. Kod, bağımlılıklar ve commit geçmişi denetlendi.
2. Bulunan sorunlar giderildi ve bunları yakalayan testler eklendi: [sürüm 1.4.1](../CHANGELOG.md).
3. 630 Python testi Python 3.11, 3.12 ve 3.13 ile, 65 panel testi Node.js ile çalıştırıldı.
4. Dosyalar tek commit olarak bu depoya aktarıldı.
