"""Whether this installation is ready for daily use: what is still open, and why it matters.

The checks are plain functions of facts the API collects, so each can be tried without a server. They
look at Sentinel itself; how the monitored computers are doing is the business of the compliance page.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

OK, WARN, FAIL = "ok", "warn", "fail"
WEIGHT = {OK: 0, WARN: 1, FAIL: 3}
BACKUP_AGE = timedelta(days=2)
SEAL_AGE = timedelta(days=2)
FREE_BYTES = 2 * 1024**3


@dataclass(frozen=True)
class Check:
    key: str
    group: str
    title: str
    state: str
    detail: str
    # What to do about it and where; empty when there is nothing to do.
    advice: str = ""
    link: str = ""


def _fresh(outcome: dict[str, Any] | None, age: timedelta, now: datetime) -> bool:
    if not outcome or not outcome.get("ok"):
        return False
    return now - datetime.fromisoformat(str(outcome["ts"])) <= age


def evaluate(facts: dict[str, Any], now: datetime) -> list[Check]:
    checks: list[Check] = []

    def add(key: str, group: str, title: str, state: str, detail: str, advice: str = "", link: str = "") -> None:
        checks.append(Check(key, group, title, state, detail, "" if state == OK else advice, "" if state == OK else link))

    secrets = facts["published_secrets"]
    add("secrets", "Güvenlik", "Gizli değerler değiştirildi", FAIL if secrets else OK,
        "Örnek değerde kalanlar: " + ", ".join(secrets) if secrets else "Hiçbir gizli değer depodaki örnekte değil",
        ".env dosyasında bu değişkenlere rastgele değerler yazıp sunucuyu yeniden başlatın.")

    add("https", "Güvenlik", "Panel şifreli bağlantıyla açılıyor",
        OK if facts["https"] or facts["local"] else FAIL,
        "HTTPS" if facts["https"] else "Bağlantı bu bilgisayarın içinde kalıyor" if facts["local"] else
        "HTTP: parola ve veriler ağda okunabilir",
        "Sunucunun önüne TLS sertifikası olan bir ters vekil koyun.")

    admins, protected = facts["admins"], facts["admins_2fa"]
    add("two_factor", "Güvenlik", "Yöneticiler iki adımlı doğrulama kullanıyor", OK if protected == admins else WARN,
        f"{admins} yöneticinin {protected} tanesinde açık",
        "Her yönetici Hesabım sekmesinden açmalı; Erişim ve Gizlilik sekmesinden zorunlu tutabilirsiniz.", "/settings?tab=privacy")
    add("second_admin", "Güvenlik", "Yedek yönetici var", OK if admins > 1 else WARN, f"{admins} yönetici hesabı",
        "Tek yönetici erişimini yitirirse panel yönetilemez. İkinci bir yönetici hesabı açın.", "/settings?tab=users")
    add("network", "Güvenlik", "Panel ağa göre kısıtlı", OK if facts["network"] or facts["local"] else WARN,
        "İzin verilen adresler tanımlı" if facts["network"] else
        "Panel yalnızca bu bilgisayardan kullanılıyor" if facts["local"] else "Panel her adresten açılabiliyor",
        "Yönetim ağının adreslerini Ağ Kısıtlaması kartına yazın.", "/settings?tab=privacy")

    channels = facts["channels"]
    failing = [name for name, channel in channels.items() if channel["enabled"] and channel["last_error"]]
    enabled = [name for name, channel in channels.items() if channel["enabled"]]
    add("channel", "Bildirim", "Bir bildirim kanalı çalışıyor", FAIL if not enabled else WARN if failing else OK,
        "Hiçbir kanal tanımlı değil" if not enabled else
        f"Son gönderimi başarısız: {', '.join(failing)}" if failing else f"Tanımlı kanallar: {', '.join(enabled)}",
        "Webhook, e-posta veya syslog tanımlayıp Bildirimler sekmesinden deneyin.", "/settings?tab=notifications")
    if channels["webhook"]["enabled"]:
        add("signature", "Bildirim", "Webhook iletileri imzalı", OK if facts["webhook_signed"] else WARN,
            "HMAC-SHA256 ile imzalanıyor" if facts["webhook_signed"] else "Alıcı sahte iletiyi ayırt edemez",
            "SENTINEL_WEBHOOK_SECRET değişkenini tanımlayın ve alıcıda imzayı denetleyin.")
    if channels["syslog"]["enabled"]:
        add("syslog_tls", "Bildirim", "Syslog bağlantısı şifreli", OK if facts["syslog_protocol"] == "tls" else WARN,
            f"Taşıma: {facts['syslog_protocol'].upper()}",
            "Alıcı destekliyorsa SENTINEL_SYSLOG_PROTOCOL değerini tls yapın.")
    add("escalation", "Bildirim", "Ele alınmayan uyarılar yükseltiliyor", OK if facts["escalation"] else WARN,
        "Açık" if facts["escalation"] else "Kapalı: gözden kaçan uyarı bir daha bildirilmez",
        "Uyarı Sonrası Kurallar kartında bir süre belirleyin.", "/settings?tab=notifications")

    backup = _fresh(facts["last_backup"], BACKUP_AGE, now)
    add("backup", "Süreklilik", "Güncel bir yedek var", OK if backup and facts["daily_backup"] else WARN if backup else FAIL,
        "Son iki gün içinde alındı" + ("" if facts["daily_backup"] else ", ancak günlük yedek kapalı") if backup else
        "Son iki günde başarılı bir otomatik yedek yok",
        "Günlük Bakım kartında yedeği açın; yedek dizinini başka bir diske de kopyalayın.", "/settings?tab=storage")
    seal = _fresh(facts["last_seal"], SEAL_AGE, now)
    add("seal", "Süreklilik", "İşlem kaydı mührü dışarıda saklanıyor", OK if seal and facts["daily_seal"] else WARN,
        "Son iki gün içinde gönderildi" if seal else "Son iki günde gönderilmiş bir mühür yok",
        "Günlük Bakım kartında günlük mührü açın.", "/settings?tab=storage")
    free = facts["free_bytes"]
    if free is not None:
        add("disk", "Süreklilik", "Sunucuda boş alan var", OK if free >= FREE_BYTES else FAIL,
            f"{free / 1024**3:.1f} GB boş".replace(".", ","), "Eski yedekleri taşıyın veya saklama sürelerini kısaltın.",
            "/settings?tab=storage")

    hosts, outdated, silent = facts["hosts"], facts["outdated"], facts["silent"]
    add("agents", "Kapsam", "Bilgisayarlar kayıtlı", OK if hosts else FAIL, f"{hosts} bilgisayar",
        "Ajan Kurulumu sekmesindeki komutu izlenecek bilgisayarlarda çalıştırın.", "/settings?tab=agents")
    if hosts:
        add("versions", "Kapsam", "Ajanlar güncel", OK if not outdated else WARN,
            f"{outdated} ajan eski sürümde" if outdated else "Hepsi aynı sürümde",
            "Eski ajanları yeni sürümle yeniden kurun; kayıtları korunur.", "/hosts")
        add("silent", "Kapsam", "Uzun süredir susan bilgisayar yok", OK if not silent else WARN,
            f"{silent} bilgisayar 30 günden uzun süredir veri göndermiyor" if silent else "Tüm kayıtlar güncel",
            "Kullanılmayan kayıtları Varlıklar sayfasından silin.", "/estate")
        unnamed = hosts - facts["assets"]
        add("assets", "Kapsam", "Varlık bilgileri girildi", OK if not unnamed else WARN,
            f"{unnamed} bilgisayarın sahibi ve kritikliği belirsiz" if unnamed else "Her bilgisayarın kaydı var",
            "Olay anında kimi arayacağınızı bilmek için Varlıklar sayfasını doldurun.", "/estate")
    return checks


def score(checks: list[Check]) -> int:
    """From 0 to 100. An open point that endangers the installation costs three times one that weakens it."""
    worst = WEIGHT[FAIL] * len(checks)
    return round(100 - 100 * sum(WEIGHT[check.state] for check in checks) / worst) if checks else 0
