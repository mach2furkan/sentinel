import type { Topic } from "../lib/team";

export const HOW_TO: Topic[] = [
  { title: "Yeni bir bilgisayar nasıl eklenir?", text: "Ayarlar > Ajan Kurulumu sekmesinden süreli bir kayıt anahtarı oluşturun ve kurulum komutunu bilgisayarda çalıştırın. Bilgisayar ilk bildiriminden sonra listede görünür. Görünmüyorsa o bilgisayarda ajanı --doctor seçeneğiyle çalıştırın; sunucuya giden yolu adım adım denetler.", to: "/settings?tab=agents", link: "Ajan kurulumu" },
  { title: "Bir uyarı geldiğinde ne yapılır?", text: "Uyarıyı açın, incelemeye alın ve müdahale kılavuzundaki adımları izleyin. Aynı kuralın geçmişte nasıl sonuçlandığı ve benzer uyarılar aynı pencerededir. Bitirdiğinizde kapanış nedenini seçin; yanlış alarm oranı buradan hesaplanır.", to: "/alerts", link: "Uyarılar" },
  { title: "Aynı nedenden gelen çok sayıda uyarı nasıl ele alınır?", text: "Uyarılar sayfasında Gruplu görünümü seçin. Her kural tek satırda, etkilediği bilgisayarlarla birlikte görünür; grubun tamamını incelemeye alabilir, üstlenebilir veya kapatabilirsiniz.", to: "/alerts", link: "Uyarılar" },
  { title: "Vaka ne zaman açılır?", text: "Birden çok uyarı aynı olaya aitse veya iş birden fazla kişiyi gerektiriyorsa. Vakada görevler, notlar ve delil özetleri bir arada tutulur. Aynı olay için iki vaka açıldıysa birleştirin; kapattıktan sonra öğrenilenleri değerlendirme olarak yazın.", to: "/cases", link: "Vakalar" },
  { title: "Gürültülü bir kural nasıl azaltılır?", text: "Önce eşik önerilerine bakın: öneri, kendi bilgisayarlarınızın son yedi günündeki ölçümlerden hesaplanır. Tek bir bilgisayar içinse o bilgisayarın etiketine eşik profili tanımlayın. Geçici durumlarda uyarıyı susturun veya bilgisayarı bakıma alın.", to: "/settings?tab=thresholds", link: "Eşikler" },
  { title: "Bakım sırasında uyarı gelmesi nasıl önlenir?", text: "Bir kerelik işlerde bilgisayar sayfasındaki Bakıma al düğmesini, her hafta yinelenen işlerde Otomasyon sayfasındaki bakım planlarını kullanın. Veri toplanmaya devam eder, yalnızca uyarı üretilmez.", to: "/automation?tab=plans", link: "Bakım planları" },
  { title: "Bir bilgisayar çalındı, ne yapmalıyım?", text: "Bilgisayar sayfasındaki Ajan düğmesiyle ajanı engelleyin; sunucu o bilgisayardan veri kabul etmez, geçmiş kayıtlar korunur. Ardından vaka açın ve o bilgisayarda oturum açan hesapların parolalarını değiştirin.", to: "/hosts", link: "Bilgisayarlar" },
  { title: "Şüpheli bir adres veya dosya tüm bilgisayarlarda nasıl aranır?", text: "Tehdit Avı olay, süreç ve bağlantı kayıtlarında arar. Değeri sürekli izlemek için Otomasyon sayfasındaki gösterge listesine ekleyin; görüldüğü anda uyarı üretir.", to: "/hunt", link: "Tehdit Avı" },
  { title: "Olay kayıtlarında ne aradığımı tam bilmiyorsam?", text: "Akıllı Arama sayfasına aradığınızı kendi sözcüklerinizle yazın, örneğin \"hatalı parola denemesi\". Kayıtlar sorguya uygunluğuna göre sıralanır; Türkçe sorgu İngilizce kayıtları da bulur. Bir kaydı açınca ona benzeyenler listelenir. Kalıplar sekmesi kayıtları türlerine göre gruplar ve nadir görülenleri öne çıkarır.", to: "/events/search", link: "Akıllı Arama" },
  { title: "Gece bildirimleri nasıl kısılır?", text: "Bildirimler sekmesinde sessiz saatleri açın. Kritik uyarılar yine hemen gelir; diğerleri sabah tek özette toplanır. Nöbet çizelgesi açıksa ciddi uyarılar nöbetçiye kendiliğinden atanır.", to: "/settings?tab=notifications", link: "Bildirimler" },
  { title: "Kurulum eksiksiz mi?", text: "Kurulum Denetimi sayfası gizli değerleri, yedeği, bildirim kanalını, şifreli bağlantıyı ve hesap güvenliğini denetler ve eksikler için ne yapılacağını yazar.", to: "/readiness", link: "Kurulum denetimi" },
];

export const SCORES: Topic[] = [
  { title: "Risk puanı (0-100)", text: "Bir bilgisayarın etkin uyarılarının ağırlık toplamıdır: kritik 40, yüksek 25, orta 10, düşük 4 puan. En çok 100 olur. Uyarılar kapandıkça kendiliğinden düşer." },
  { title: "Müdahale önceliği", text: "Risk puanının bilgisayarın kritikliğiyle çarpımıdır: düşük 0,5, normal 1, yüksek 1,5, kritik 2. Aynı riskte önce işi durduracak bilgisayara bakılmasını sağlar.", to: "/estate", link: "Varlıklar" },
  { title: "Uyumluluk puanı", text: "Güvenlik duvarı, antivirüs, disk şifreleme, güncelleme gibi denetimlerden geçenlerin ağırlıklı payıdır. Ajanın okuyamadığı ayarlar bilinmiyor sayılır ve puanı etkilemez.", to: "/compliance", link: "Uyumluluk" },
  { title: "Hazırlık puanı", text: "Sentinel kurulumunun kendisini ölçer. Gerekli bir eksik, önerilen bir eksiğin üç katı puan düşürür.", to: "/readiness", link: "Kurulum denetimi" },
  { title: "Müdahale hedefi (SLA)", text: "Bir uyarının önem derecesine göre kaç dakika içinde incelemeye alınması ve kapatılması gerektiğidir. Oran, süresi içinde tamamlananların payını gösterir.", to: "/sla", link: "Müdahale hedefleri" },
  { title: "Arama puanı (BM25)", text: "Bir kaydın sorguya ne kadar uyduğudur. Az kayıtta geçen sözcükler çok, eş anlamlılar yarım sayılır. Puan yalnızca aynı aramadaki kayıtları karşılaştırmaya yarar." , to: "/events/search", link: "Akıllı Arama" },
  { title: "Nadirlik (bit)", text: "Bir kayıt türünün ne kadar seyrek görüldüğüdür. Her bir bitlik artış, türün iki kat daha seyrek olduğunu gösterir.", to: "/events/search?tab=patterns", link: "Kalıplar" },
  { title: "Z skoru", text: "Bir ölçümün o bilgisayarın kendi ortalamasından kaç standart sapma uzakta olduğudur. Sabit eşik aşılmasa da olağan dışı davranışı yakalar." },
];

export const GLOSSARY: Topic[] = [
  { title: "Ajan", text: "İzlenen bilgisayarda çalışan, ölçümleri toplayıp sunucuya gönderen program. Uzaktan komut çalıştırmaz." },
  { title: "ATT&CK", text: "MITRE kurumunun saldırgan davranışlarını taktik ve tekniklere ayıran ortak sözlüğü. Kurallar bu tekniklerle eşlenmiştir." },
  { title: "CEF", text: "Güvenlik ürünlerinin olayları SIEM sistemlerine aktarmakta kullandığı ortak satır biçimi." },
  { title: "Delil özeti (SHA-256)", text: "Bir dosyanın içeriğinden hesaplanan 64 haneli değer. Dosyanın sonradan değişip değişmediğini gösterir; dosya sunucuya yüklenmez." },
  { title: "Gösterge (IOC)", text: "Zararlı etkinlikle ilişkilendirilen IP adresi, süreç adı, hesap veya dosya özeti." },
  { title: "Kayıt anahtarı", text: "Ajanın sunucuya ilk kez kaydolurken gösterdiği değer. Sonrasında her bilgisayar kendi erişim anahtarını kullanır." },
  { title: "Mühür", text: "İşlem kaydındaki son özetin dışarıya gönderilen kopyası. Kaydın geriye dönük değiştirilmediğini kanıtlamaya yarar." },
  { title: "Referans (baseline)", text: "Bir bilgisayarın olağan davranışının ölçümlerden öğrenilen özeti." },
  { title: "Sapma", text: "Bilgisayarın başlangıç programı, açık port veya hesap gibi ayarlarının önceki duruma göre değişmesi." },
  { title: "SBOM", text: "Bir bilgisayardaki yazılımların CycloneDX biçimindeki listesi. Açık taramalarında kullanılır." },
  { title: "SIEM", text: "Farklı kaynaklardan gelen güvenlik kayıtlarını toplayıp ilişkilendiren merkezi sistem." },
  { title: "Syslog", text: "Sistemlerin kayıt satırlarını ağ üzerinden iletmek için kullandığı standart. TLS ile şifrelenebilir." },
  { title: "Vaka", text: "Aynı olaya ait uyarıların, görevlerin, notların ve delillerin toplandığı inceleme dosyası." },
  { title: "Webhook", text: "Yeni uyarıların bir adrese HTTP isteğiyle gönderilmesi. Sohbet uygulamaları ve otomasyon araçları bu yolla bağlanır." },
  { title: "Yükseltme", text: "Belirlenen sürede ele alınmayan uyarının ikinci kez bildirilmesi." },
];
