# Sentinel Kullanım Kılavuzu

Bu kılavuz paneli kullanacak kişiler içindir. Kurulum [README](../README.md#kurulum) dosyasında, yöntemlerin ayrıntısı
[teknik raporda](RAPOR.md) anlatılır. Aynı konuların kısa hali paneldeki **Yardım** sayfasında aranabilir.

Ekran görüntülerindeki bilgisayarlar, kişiler ve adresler kurgudur.

## İçindekiler

1. [Giriş ve roller](#1-giriş-ve-roller)
2. [İlk gün: kurulumun tamamlanması](#2-ilk-gün-kurulumun-tamamlanması)
3. [Bilgisayar ekleme](#3-bilgisayar-ekleme)
4. [Günlük izleme](#4-günlük-izleme)
5. [Uyarıyla çalışma](#5-uyarıyla-çalışma)
6. [Vaka yönetimi](#6-vaka-yönetimi)
7. [Araştırma](#7-araştırma)
8. [Ekip, nöbet ve bildirimler](#8-ekip-nöbet-ve-bildirimler)
9. [Kuralların kuruma uyarlanması](#9-kuralların-kuruma-uyarlanması)
10. [Raporlar](#10-raporlar)
11. [Hesap ve görünüm](#11-hesap-ve-görünüm)
12. [Bakım ve yedek](#12-bakım-ve-yedek)
13. [Sorun giderme](#13-sorun-giderme)

## 1. Giriş ve roller

Panel adresi ve ilk yönetici hesabı `python run.py` komutunun çıktısındadır. İki rol vardır:

| Rol | Yapabildikleri |
| --- | --- |
| İzleyici | Tüm sayfaları görür, dışa aktarır, kendi hesabını yönetir |
| Yönetici | Ek olarak uyarı ve vakaları işler, ayarları ve kullanıcıları değiştirir |

Yeni kullanıcı **Ayarlar > Kullanıcılar** sekmesinden eklenir.

## 2. İlk gün: kurulumun tamamlanması

**Kurulum Denetimi** sayfası eksik kalanları sıralar. "Gerekli" olanlar kullanımdan önce tamamlanmalı, "Önerilir" olanlar
kurulumu güçlendirir. Çoğu maddenin yanındaki **Aç** düğmesi ilgili ayara götürür.

![Kurulum denetimi](screenshots/kurulum-denetimi.png)

Yardım isterken **Destek dosyası** düğmesiyle indirilen özeti paylaşabilirsiniz; bilgisayar adı, kişi, adres ve gizli değer
içermez.

## 3. Bilgisayar ekleme

1. **Ayarlar > Ajan Kurulumu** sekmesinde bir süreli kayıt anahtarı oluşturun: ad, isteğe bağlı etiket, geçerlilik ve en
   çok kaç bilgisayarda kullanılacağı.
2. Anahtar yalnızca o anda gösterilir; kopyalayın.
3. `agent` klasörünü bilgisayara kopyalayın ve sayfadaki Windows veya Linux/macOS komutunu bu anahtarla çalıştırın.
4. Bilgisayar birkaç saniye içinde **Bilgisayarlar** sayfasında görünür. Etiket yazdıysanız kendiliğinden eklenir.

![Kayıt anahtarları](screenshots/kayit-anahtarlari.png)

Ardından **Varlıklar** sayfasında bilgisayarın sahibini, yerini ve kritikliğini girin. Kritiklik, hangi bilgisayara önce
bakılacağını belirler.

**Bilgisayar çalındıysa** bilgisayar sayfasındaki **Ajan** düğmesinden ajanı engelleyin. Geçmiş kayıtlar korunur, yeni veri
kabul edilmez.

## 4. Günlük izleme

**Genel Bakış** filonun durumunu, etkin uyarıları ve risk eğilimini özetler.

![Genel durum](screenshots/genel-durum.png)

| Sayfa | Ne zaman bakılır |
| --- | --- |
| Canlı Akış | Olaylar gelirken izlemek için |
| Canlı Duvar | Büyük ekranda sürekli gösterim için |
| Bilgisayarlar | Bir bilgisayarı bulmak veya karşılaştırmak için |
| Varlıklar | Önceliğe göre sıralı liste, gruplar ve sessiz bilgisayarlar için |
| Kapasite | Hangi diskin ne zaman dolacağını görmek için |
| Değişiklik İzleme | Temel duruma göre açılan port ve başlangıç öğeleri için |

Bilgisayar sayfasındaki **Olağan Gün** grafiği bugünü önceki günlerin aynı saatleriyle karşılaştırır. Mavi çizgi üst sınırın
üzerinde kalıyorsa bilgisayar o saat için alışılmadık biçimde yoğundur.

![Olağan gün](screenshots/olagan-gun.png)

**Günlük** sekmesine donanım değişikliği veya arıza gibi bilgileri yazın; bir sonraki kişi aynı şeyi yeniden araştırmaz.

## 5. Uyarıyla çalışma

1. **Uyarılar** sayfasını açın. **Gruplu** görünüm aynı nedenden gelenleri tek satırda toplar.
2. Uyarıya tıklayın: ölçüm grafiği, ilişkili olaylar, müdahale kılavuzu ve aynı kuralın önceki sonuçları görünür.
3. **İncelemeye Al** ile üstlenin. Müdahale hedefi süresi bu anda durur.
4. İşiniz bitince kapanış nedenini seçip **Uyarıyı Kapat** düğmesine basın.

![Gruplu uyarılar](screenshots/gruplu-uyarilar.png)

Kapanış nedeni önemlidir: kural isabeti ve eşik önerileri bu seçimden hesaplanır.

Bir durumu anlatan uyarılar (yüksek işlemci, kapalı güvenlik duvarı) düzelince kendiliğinden kapanır. Bir olayı anlatanlar
(dosya değişikliği, USB) siz kapatana kadar açık kalır.

## 6. Vaka yönetimi

Birden çok uyarı aynı olaya aitse veya iş paylaşılacaksa **Vakalar** sayfasında vaka açın.

- **Görevler:** kılavuzun adımları tek tıkla eklenir.
- **Deliller:** seçtiğiniz dosyanın özeti tarayıcıda hesaplanır; dosya gönderilmez. Kayıt sonradan değiştirilemez.
- **Birleştir:** aynı olay için açılmış başka bir vakanın içeriğini bu vakaya taşır ve onu kapatır.
- **Değerlendirme:** vaka kapanınca kök neden, etki, iyi giden ve iyileştirilecek yazılır.
- **Markdown / JSON:** vakanın tamamı tek belge olarak iner.

![Vaka ve deliller](screenshots/vaka-delilleri.png)

![Olay sonrası değerlendirme](screenshots/degerlendirme.png)

## 7. Araştırma

| Soru | Sayfa |
| --- | --- |
| Bu süreç, adres veya port başka nerede var? | Tehdit Avı |
| Bu kullanıcı veya IP adresi nerelerde görüldü? | İz Sürme |
| Bu USB aygıtı hangi bilgisayarlara takıldı? | Aygıt ve Dosya |
| Bu program kimde kurulu, hangi sürümde? | Yazılım Envanteri |
| Ne aradığımı biliyorum ama kayıtta nasıl yazdığını bilmiyorum | Akıllı Arama |
| Daha önce görülmemiş, nadir bir kayıt türü var mı? | Akıllı Arama, Kalıplar sekmesi |
| Olaydan hemen önce ve sonra ne oldu? | Olay Kayıtları, bir olaya tıklayıp bağlamını açın |

**Ctrl+K** (macOS'ta ⌘K) her sayfadan bilgisayar, uyarı ve kural arar.

**Akıllı Arama** kayıtları sorguya uygunluğuna göre sıralar. Sözcüklerin sırası önemli değildir ve Türkçe sorgu İngilizce kayıtları da
bulur. Bir kaydı açtığınızda ona benzeyenler listelenir.

![Akıllı Arama](screenshots/akilli-arama.png)

**Kalıplar** sekmesi binlerce kaydı türlerine indirger. "Önce nadir" sıralamasında en az görülen türler üsttedir; "Yeni" işareti
türün son 24 saatte ilk kez görüldüğünü belirtir. Bir satıra tıklamak o türdeki kayıtları arar.

![Kayıt kalıpları](screenshots/gunluk-kaliplari.png)

## 8. Ekip, nöbet ve bildirimler

**Vardiya Devri** sayfasındaki **Nöbet Çizelgesi** kimin nöbetçi olduğunu gösterir. Açıkken, seçilen önem derecesinden
itibaren sahipsiz yeni uyarılar ve kendiliğinden açılan vakalar nöbetçiye atanır.

![Nöbet çizelgesi](screenshots/nobet.png)

**Ayarlar > Bildirimler** sekmesinde:

- Webhook, e-posta ve syslog kanallarını **Deneme gönder** ile sınayın.
- **Saat Dilimi** seçin; zamanlanan tüm işler yaz saati geçişlerini izler.
- **Sessiz saatlerde** kritik olmayan uyarılar sabaha kadar bekletilir, sonra tek özet gelir.
- **Yükseltme** süresinde ele alınmayan uyarı ikinci kez bildirilir.
- **Günlük özet** ve **haftalık rapor** seçtiğiniz saatte gönderilir.
- **Duyuru** alanına yazdığınız satır herkesin sayfasının üstünde görünür.

![Bildirim ayarları](screenshots/uyari-kurallari.png)

## 9. Kuralların kuruma uyarlanması

| İhtiyaç | Yer |
| --- | --- |
| Bir eşik çok sık uyarıyor | Ayarlar > Tespit Kuralları: önce **Eşik Önerileri** |
| Sunucular için farklı eşik | Otomasyon > Eşik Profilleri |
| Kuruma özel kural | Otomasyon > Özel Kurallar; kaydetmeden önce geçmişte deneyin |
| İzlenecek IP, dosya özeti veya hesap | Otomasyon > Gösterge Listesi |
| Her hafta aynı saatte bakım | Otomasyon > Bakım Planı |
| Yasak program veya en düşük sürüm | Yazılım Envanteri > Yazılım İlkesi |
| Geçici olarak susturma | Uyarı ayrıntısı; en çok 7 gün |

![Eşik önerileri](screenshots/ayarlar.png)

## 10. Raporlar

**Yönetici Özeti** dönemi öncekiyle karşılaştırır, **Uyumluluk** CIS ve ISO 27001 maddelerinden ölçülebilenleri gösterir,
**Müdahale Hedefleri** sürelere uyumu verir. Sayfalar **Yazdır / PDF** ile kâğıda uygun biçimde çıkar; listeler CSV olarak iner.

![Yönetici özeti](screenshots/yonetici-ozeti.png)

## 11. Hesap ve görünüm

**Ayarlar > Hesabım** sekmesinde iki adımlı doğrulamayı açın, parolanızı değiştirin ve **Açık Oturumlar** listesini denetleyin.
Tanımadığınız bir oturumu sonlandırıp parolanızı değiştirin; parola değişince diğer oturumların tümü kapanır.

**Görünüm** kartı yazı boyutunu, yüksek karşıtlığı ve azaltılmış hareketi ayarlar. Seçim bu tarayıcıda saklanır.

![Hesabım](screenshots/gorunum.png)

## 12. Bakım ve yedek

**Ayarlar > Saklama ve Yedek** sekmesinde **Günlük Bakım** her gün yedek alır ve işlem kaydını mühürler. Yedeği aynı karttaki
**Denetle** düğmesiyle sınayın ve yedek dizinini başka bir diske de kopyalayın.

![Günlük bakım](screenshots/gunluk-bakim.png)

Geri yükleme sunucu kapalıyken yapılır: `python run.py --restore DOSYA`.

## 13. Sorun giderme

| Durum | Yapılacak |
| --- | --- |
| Bilgisayar panelde görünmüyor | O bilgisayarda kurulum komutunu `--doctor` ekleyerek çalıştırın; hangi adımda takıldığını yazar |
| Ajan "Kayıt anahtarının süresi dolmuş" diyor | Yeni bir kayıt anahtarı oluşturup `agent.toml` dosyasına yazın |
| Ajan "engellendi" yanıtı alıyor | Ayarlar > Ajan Kurulumu > Engellenen Ajanlar |
| Bildirim gelmiyor | Ayarlar > Bildirimler: son gönderimin sonucu ve hata iletisi |
| Bir toplayıcı çalışmıyor | Bilgisayar sayfası > Ajan Durumu |
| Panel "Bu ağ adresinden panele erişim kapalı" diyor | Sunucunun kurulu olduğu bilgisayardan `http://localhost:8000` ile girip ağ kısıtlamasını düzeltin |
| Telefon kayboldu, kod girilemiyor | Kurtarma kodunu kullanın veya başka bir yöneticiden ikinci adımı sıfırlamasını isteyin |
