"""Response guides: what an operator does about an alert, step by step.

Each guide covers one or more rule families. The most specific prefix wins, so a family can have its
own guide while its neighbours share a general one. The steps are advice for people; nothing here is
executed on a monitored computer.
"""

from dataclasses import dataclass
from typing import Any

PHASES = {"verify": "Doğrula", "contain": "Sınırla", "fix": "Gider", "close": "Kapat"}


@dataclass(frozen=True)
class Playbook:
    key: str
    title: str
    rules: tuple[str, ...]
    steps: tuple[tuple[str, str], ...]


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook("resource", "Kaynak tüketimi", ("perf", "anomaly", "trend"), (
        ("verify", "Kanıt grafiğinde kullanımın ne zaman ve ne hızla yükseldiğine bakın."),
        ("verify", "Süreç Geçmişi sekmesinde aynı anda hangi programın öne çıktığını bulun."),
        ("contain", "Program beklenmiyorsa ağ bağlantılarını inceleyin; bekleniyorsa sahibine haber verin."),
        ("fix", "Programı güncelleyin, yapılandırmasını düzeltin veya kapasiteyi artırın."),
        ("close", "Yük olağansa etikete özel eşik profili tanımlayın ve uyarıyı nedenini seçerek kapatın."),
    )),
    Playbook("disk", "Dolan disk", ("perf.disk", "trend.disk"), (
        ("verify", "Kapasite sayfasında birimin günlük artışını ve dolmaya kalan süreyi okuyun."),
        ("contain", "Büyüyen dosyaları bulun: günlükler, geçici dosyalar, yedekler ve veritabanı dosyaları."),
        ("fix", "Gereksiz dosyaları kurum kuralına göre arşivleyin veya birimi büyütün."),
        ("close", "Doluluk oranı eşiğin altına inince uyarı kendiliğinden kapanır; artışın durduğunu doğrulayın."),
    )),
    Playbook("hardware", "Donanım durumu", ("perf.temperature", "perf.gpu_temperature", "perf.battery", "perf.uptime"), (
        ("verify", "Bilgisayar ayrıntısındaki sıcaklık, pil ve çalışma süresi değerlerini kontrol edin."),
        ("contain", "Sıcaklık yükselmeye devam ediyorsa yükü azaltın veya bilgisayarı denetimli kapatın."),
        ("fix", "Havalandırmayı, güç bağlantısını ve bekleyen yeniden başlatmaları giderin."),
        ("close", "Değerin olağan aralığa döndüğünü doğrulayın."),
    )),
    Playbook("process", "Şüpheli süreç", ("proc", "corr.dropper", "corr.outbreak", "ioc.process"), (
        ("verify", "Sürecin dosya yolunu, kullanıcısını ve onu başlatan üst süreci inceleyin."),
        ("verify", "Tehdit Avı sayfasında aynı süreç adını tüm bilgisayarlarda arayın."),
        ("contain", "Zararlı olduğu düşünülüyorsa bilgisayarı ağdan ayırın; kanıt için kapatmayın."),
        ("fix", "Dosyanın örneğini ve özetini saklayın, ardından antivirüs taramasıyla temizleyin."),
        ("fix", "Süreci çalıştıran hesabın parolasını değiştirin ve açık oturumlarını sonlandırın."),
        ("close", "Dosya özetini ve bağlandığı adresleri gösterge listesine ekleyip uyarıyı kapatın."),
    )),
    Playbook("remote-tool", "Uzaktan erişim aracı", ("proc.remote",), (
        ("verify", "Aracın kurum tarafından onaylı olup olmadığını ve kimin kurduğunu öğrenin."),
        ("contain", "Onaysızsa aracın hizmetini durdurun ve etkin uzak oturumları kapatın."),
        ("fix", "Aracı kaldırın, başlangıç öğelerini denetleyin."),
        ("close", "Araç onaylıysa beklenen etkinlik olarak kapatın."),
    )),
    Playbook("chain", "Çok aşamalı saldırı", ("corr.chain",), (
        ("verify", "Zaman çizelgesinde uyarıların sırasını izleyin ve ilk belirtiyi bulun."),
        ("contain", "Bilgisayarı ağdan ayırın; tüm ilişkili uyarıları tek vakada toplayın."),
        ("contain", "İz Sürme sayfasında ilgili hesap ve adreslerin diğer bilgisayarlardaki izini arayın."),
        ("fix", "Giriş noktasını kapatın; güvenilir bir yedekten veya temiz kurulumdan geri dönün."),
        ("close", "Vakanın sonucuna kök nedeni ve alınan önlemleri yazın."),
    )),
    Playbook("network", "Şüpheli ağ bağlantısı", ("net", "ioc", "evt.ioc"), (
        ("verify", "Bağlantıyı kuran süreci ve uzak adresi inceleyin."),
        ("verify", "İz Sürme sayfasında adresle konuşan diğer bilgisayarları bulun."),
        ("contain", "Adres zararlıysa güvenlik duvarında engelleyin ve engelli adresler listesine ekleyin."),
        ("fix", "Bağlantıyı kuran programı kaldırın veya yapılandırmasını düzeltin."),
        ("close", "Bağlantının yeniden kurulmadığını en az bir saat izleyip uyarıyı kapatın."),
    )),
    Playbook("exposure", "Dışa açık servis", ("net.listen", "net.inbound", "evt.listen.new", "drift.listening"), (
        ("verify", "Portu dinleyen süreci ve servisin dışarıya açık olmasının gerekip gerekmediğini belirleyin."),
        ("contain", "Gerekmiyorsa servisi durdurun; gerekiyorsa erişimi güvenlik duvarında kaynak adrese göre daraltın."),
        ("fix", "Servisi yalnızca iç arayüzü dinleyecek biçimde yapılandırın."),
        ("close", "Değişiklik onaylıysa bilgisayarın temel durumunu yeniden kaydedin."),
    )),
    Playbook("scan", "Ağ taraması", ("net.scan", "net.sweep", "net.count"), (
        ("verify", "Taramayı yapan sürecin yetkili bir güvenlik veya envanter aracı olup olmadığını sorun."),
        ("contain", "Yetkisizse bilgisayarı ağdan ayırın ve kullanan hesabı kilitleyin."),
        ("verify", "Taranan bilgisayarlarda aynı zaman aralığındaki uyarı ve oturumları inceleyin."),
        ("fix", "Tarama aracını kaldırın; hesabın parolasını değiştirin."),
        ("close", "Yetkili taramalar için tekrarlayan bakım planı tanımlayın."),
    )),
    Playbook("hardening", "Zayıflayan koruma", ("sec",), (
        ("verify", "Ayarın kim tarafından ve ne zaman değiştiğini olay kayıtlarında arayın."),
        ("contain", "Aynı anda başka uyarılar varsa korumanın saldırgan tarafından kapatılmış olabileceğini düşünün."),
        ("fix", "Korumayı yeniden açın, imzaları ve işletim sistemi güncellemelerini yükleyin."),
        ("close", "Uyumluluk sayfasında denetimin sağlandığını doğrulayın."),
    )),
    Playbook("persistence", "Kalıcılık belirtisi",
             ("sec.autorun", "evt.startup", "drift.startup", "evt.log.service"), (
        ("verify", "Öğenin gösterdiği programın yayıncısını, yolunu ve kurulma zamanını inceleyin."),
        ("contain", "Tanınmıyorsa öğeyi devre dışı bırakın; programı silmeden önce örneğini saklayın."),
        ("fix", "Programı kaldırın ve bilgisayarı tam taramadan geçirin."),
        ("close", "Öğe onaylıysa temel durumu yeniden kaydedin."),
    )),
    Playbook("integrity", "Dosya bütünlüğü", ("evt.integrity",), (
        ("verify", "Değişikliğin planlı bir güncelleme veya bakımla aynı ana denk gelip gelmediğine bakın."),
        ("verify", "Dosyanın yeni özetini bilinen sağlam sürümle karşılaştırın."),
        ("contain", "Toplu değişiklik fidye yazılımı belirtisidir: bilgisayarı hemen ağdan ayırın."),
        ("fix", "Dosyayı güvenilir yedekten geri yükleyin."),
        ("close", "Planlı değişikliği beklenen etkinlik olarak kapatın."),
    )),
    Playbook("usb", "Harici aygıt", ("evt.usb",), (
        ("verify", "Aygıtın kime ait olduğunu ve başka bilgisayarlara takılıp takılmadığını Aygıt ve Dosya sayfasında görün."),
        ("contain", "Sahibi bilinmeyen aygıtı çıkarın ve incelenmek üzere saklayın."),
        ("fix", "Bilgisayarda aygıt takıldıktan sonra başlayan süreçleri tarayın."),
        ("close", "Aygıt kurum envanterindeyse beklenen etkinlik olarak kapatın."),
    )),
    Playbook("log-tampering", "Günlük kayıtlarına müdahale", ("evt.log.audit_cleared", "evt.log.audit_policy"), (
        ("verify", "İşlemi yapan hesabı ve o sırada açık oturumları belirleyin."),
        ("contain", "Hesabı kilitleyin; silinen kayıtların merkezdeki kopyasını dışa aktarın."),
        ("verify", "Müdahaleden önceki bir saati olay bağlamı görünümünde inceleyin."),
        ("fix", "Denetim ilkesini kurum ayarına döndürün."),
        ("close", "Bulguları vakaya yazmadan uyarıyı kapatmayın."),
    )),
    Playbook("account", "Hesap değişikliği", ("evt.log", "evt.account"), (
        ("verify", "Değişikliğin bir talep kaydına dayanıp dayanmadığını sorumlu birimden öğrenin."),
        ("contain", "Onaysızsa hesabı devre dışı bırakın veya grup üyeliğini geri alın."),
        ("verify", "İz Sürme sayfasında hesabın diğer bilgisayarlardaki etkinliğine bakın."),
        ("fix", "Değişikliği yapan yönetici hesabının parolasını yenileyin."),
        ("close", "Onaylı değişikliği beklenen etkinlik olarak kapatın."),
    )),
    Playbook("password-attack", "Parola saldırısı", ("evt.auth", "evt.log.lockout"), (
        ("verify", "Analiz sayfasında hedeflenen hesapları ve kaynak adresi belirleyin."),
        ("verify", "Aynı kaynaktan başarılı bir oturum açılıp açılmadığını denetleyin."),
        ("contain", "Kaynak adresi güvenlik duvarında engelleyin."),
        ("fix", "Oturum açıldıysa hesabın parolasını değiştirin ve tüm oturumlarını sonlandırın."),
        ("fix", "Uzaktan erişimi VPN arkasına alın ve iki adımlı doğrulamayı açın."),
        ("close", "Adresi gösterge listesine ekleyip uyarıyı kapatın."),
    )),
    Playbook("software", "Yazılım ilkesi", ("software", "evt.software"), (
        ("verify", "Bilgisayarın Yazılımlar sekmesinde programı ve sürümünü doğrulayın."),
        ("verify", "Yazılım olaylarından programın ne zaman kurulduğunu, o sırada kimin oturumunun açık olduğunu bulun."),
        ("contain", "Program çalışıyorsa bağlantılarını inceleyin; gerekiyorsa kullanıcıyla görüşüp kapattırın."),
        ("fix", "Yasak programı kaldırın veya programı izin verilen sürüme güncelleyin."),
        ("close", "Ajan yeni listeyi bildirince uyarı kendiliğinden kapanır; istisna gerekiyorsa ilkeyi daraltın."),
    )),
    Playbook("session", "Olağan dışı oturum", ("evt.session", "corr.session", "ioc.user"), (
        ("verify", "Oturumu açan kişiye ulaşıp bağlantının kendisine ait olduğunu doğrulatın."),
        ("contain", "Doğrulanamıyorsa oturumu kapatın ve hesabı kilitleyin."),
        ("verify", "Hesabın aynı saatlerde bağlandığı diğer bilgisayarları İz Sürme sayfasında inceleyin."),
        ("fix", "Hesabın parolasını değiştirin."),
        ("close", "Kaynak tanınıyorsa beklenen etkinlik olarak kapatın."),
    )),
    Playbook("agent", "Ajan ve bağlantı", ("agent", "evt.agent", "evt.reboot", "evt.host.renamed"), (
        ("verify", "Bilgisayarın açık ve ağa bağlı olduğunu, planlı bir çalışma olup olmadığını kontrol edin."),
        ("verify", "Bağlantı kesilmeden hemen önceki olay ve uyarılara bakın; ajan bilerek durdurulmuş olabilir."),
        ("fix", "Ajan hizmetini yeniden başlatın, saat eşitlemesini ve toplayıcı hatasını giderin."),
        ("close", "Ajan durumunda tüm toplayıcıların çalıştığını doğrulayın."),
    )),
    Playbook("custom", "Kuruma özel kural", ("evt.custom",), (
        ("verify", "Kuralın açıklamasını ve onu tetikleyen olay kayıtlarını okuyun."),
        ("verify", "Olay bağlamı görünümünde aynı dakikalarda başka ne olduğuna bakın."),
        ("contain", "Kural sahibine haber verin ve kurumun ilgili yönergesini uygulayın."),
        ("close", "Kural sık yanlış alarm veriyorsa koşullarını deneme ekranında daraltın."),
    )),
)

_BY_PREFIX = sorted(
    ((prefix, playbook) for playbook in PLAYBOOKS for prefix in playbook.rules), key=lambda item: len(item[0]), reverse=True,
)


def find(rule_key: str) -> Playbook | None:
    family = rule_key.split(":", 1)[0]
    return next((book for prefix, book in _BY_PREFIX if family == prefix or family.startswith(prefix + ".")), None)


def playbook_out(playbook: Playbook) -> dict[str, Any]:
    return {
        "key": playbook.key, "title": playbook.title,
        "steps": [{"phase": phase, "phase_label": PHASES[phase], "text": text} for phase, text in playbook.steps],
    }


def for_rule(rule_key: str) -> dict[str, Any] | None:
    playbook = find(rule_key)
    return playbook_out(playbook) if playbook else None
