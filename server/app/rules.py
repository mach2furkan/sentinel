"""Catalogue of the detection rules: what each rule means and which adversary technique it relates to.

The detection functions identify their findings by rule key. This module describes the key families
for people: the panel lists them, alerts carry the matching MITRE ATT&CK techniques, and the report
documents them. Technique identifiers follow MITRE ATT&CK for Enterprise.
"""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Rule:
    key: str
    title: str
    category: str
    severity: str
    # "state" alerts close by themselves once the condition clears; "event" alerts wait for an operator.
    kind: str
    description: str
    mitre: tuple[tuple[str, str], ...] = ()
    settings: tuple[str, ...] = field(default_factory=tuple)


# The stages of an attack in the order of MITRE ATT&CK for Enterprise, with the names the panel shows.
TACTICS: dict[str, str] = {
    "initial-access": "İlk Erişim",
    "execution": "Çalıştırma",
    "persistence": "Kalıcılık",
    "privilege-escalation": "Yetki Yükseltme",
    "defense-evasion": "Savunmadan Kaçınma",
    "credential-access": "Kimlik Bilgisi Erişimi",
    "discovery": "Keşif",
    "lateral-movement": "Yanal Hareket",
    "command-and-control": "Komuta ve Kontrol",
    "exfiltration": "Veri Sızdırma",
    "impact": "Etki",
}

# The tactic each technique of the catalogue serves. A technique that serves several is listed under
# the one the rule that cites it is about. Sub-techniques belong to the tactic of their parent.
TECHNIQUE_TACTIC: dict[str, str] = {
    "T1078": "initial-access", "T1091": "initial-access", "T1133": "initial-access",
    "T1059": "execution", "T1072": "execution", "T1204": "execution",
    "T1098": "persistence", "T1136": "persistence", "T1505": "persistence", "T1543": "persistence", "T1547": "persistence",
    "T1548": "privilege-escalation",
    "T1036": "defense-evasion", "T1070": "defense-evasion", "T1562": "defense-evasion", "T1564": "defense-evasion",
    "T1003": "credential-access", "T1110": "credential-access", "T1187": "credential-access",
    "T1046": "discovery",
    "T1021": "lateral-movement",
    "T1071": "command-and-control", "T1105": "command-and-control", "T1219": "command-and-control",
    "T1571": "command-and-control",
    "T1041": "exfiltration", "T1048": "exfiltration", "T1052": "exfiltration",
    "T1485": "impact", "T1486": "impact", "T1496": "impact", "T1529": "impact", "T1531": "impact", "T1565": "impact",
}

BRUTE_FORCE = ("T1110", "Brute Force")
SPRAYING = ("T1110.003", "Password Spraying")
VALID_ACCOUNTS = ("T1078", "Valid Accounts")
REMOTE_SERVICES = ("T1021", "Remote Services")
HIJACKING = ("T1496", "Resource Hijacking")
DISABLE_TOOLS = ("T1562.001", "Impair Defenses: Disable or Modify Tools")

RULES: tuple[Rule, ...] = (
    Rule("perf.cpu", "Yüksek işlemci kullanımı", "performance", "medium", "state",
         "İşlemci kullanımı art arda N ölçüm boyunca eşiğin üzerinde.", (HIJACKING,), ("cpu_percent", "sustained_samples")),
    Rule("perf.memory", "Yüksek bellek kullanımı", "performance", "medium", "state",
         "Bellek kullanımı art arda N ölçüm boyunca eşiğin üzerinde.", (), ("memory_percent", "sustained_samples")),
    Rule("perf.disk", "Disk dolmak üzere", "performance", "medium", "state",
         "Bir disk biriminin doluluk oranı eşiğin üzerinde.", (), ("disk_percent",)),
    Rule("perf.temperature", "Yüksek donanım sıcaklığı", "performance", "high", "state",
         "Ölçülen donanım sıcaklığı eşiğin üzerinde.", (), ("temperature_c",)),
    Rule("perf.gpu_temperature", "Yüksek ekran kartı sıcaklığı", "performance", "high", "state",
         "Ekran kartının sıcaklığı eşiğin üzerinde.", (HIJACKING,), ("gpu_temperature_c",)),
    Rule("perf.swap", "Takas alanı tükeniyor", "performance", "low", "state",
         "Bellek baskısı altındayken takas alanının doluluk oranı eşiğin üzerinde.", (), ("swap_percent",)),
    Rule("perf.battery", "Pil seviyesi düşük", "performance", "low", "state",
         "Bilgisayar pilden çalışıyor ve pil seviyesi eşiğin altında.", (), ("battery_percent",)),
    Rule("perf.uptime", "Bilgisayar uzun süredir yeniden başlatılmadı", "performance", "low", "state",
         "Kesintisiz çalışma süresi eşiği aştı; yeniden başlatma gerektiren güncellemeler bekliyor olabilir.",
         (), ("uptime_days",)),
    Rule("anomaly.cpu", "Olağan dışı işlemci kullanımı", "anomaly", "medium", "state",
         "İşlemci kullanımı bilgisayarın kendi son iki saatlik davranışından kalıcı biçimde sapıyor.",
         (HIJACKING,), ("zscore", "sustained_samples", "baseline_min_samples")),
    Rule("anomaly.memory", "Olağan dışı bellek kullanımı", "anomaly", "medium", "state",
         "Bellek kullanımı bilgisayarın olağan seviyesinden kalıcı biçimde sapıyor.",
         (), ("zscore", "sustained_samples", "baseline_min_samples")),
    Rule("anomaly.upload", "Olağan dışı giden ağ trafiği", "anomaly", "medium", "state",
         "Giden trafik bilgisayarın olağan seviyesinin çok üzerinde; veri sızdırma belirtisi olabilir.",
         (("T1041", "Exfiltration Over C2 Channel"), ("T1048", "Exfiltration Over Alternative Protocol")),
         ("zscore", "sustained_samples", "baseline_min_samples")),
    Rule("anomaly.processes", "Olağan dışı süreç sayısı", "anomaly", "medium", "state",
         "Çalışan süreç sayısı bilgisayarın olağan seviyesinin çok üzerinde.",
         (), ("zscore", "sustained_samples", "baseline_min_samples")),
    Rule("trend.memory", "Bellek kullanımı düzenli olarak artıyor", "performance", "medium", "state",
         "Bellek kullanımına uydurulan doğrunun eğimi, eşiğe öngörülen süre içinde ulaşılacağını gösteriyor.",
         (), ("trend_horizon_minutes", "trend_min_r2", "memory_percent")),
    Rule("trend.disk", "Disk hızla doluyor", "performance", "medium", "state",
         "Disk doluluk oranına uydurulan doğrunun eğimi, birimin öngörülen süre içinde dolacağını gösteriyor.",
         (), ("disk_forecast_hours", "trend_min_r2")),
    Rule("proc.suspicious", "Şüpheli süreç", "process", "critical", "state",
         "İzleme listesindeki bir adla eşleşen süreç çalışıyor.",
         (("T1003", "OS Credential Dumping"), HIJACKING), ("suspicious_processes",)),
    Rule("proc.tempdir", "Geçici dizinden çalışan süreç", "process", "medium", "state",
         "Bir süreç geçici dosya dizininden başlatılmış.", (("T1204", "User Execution"),)),
    Rule("proc.masquerade", "Sistem süreci taklidi", "process", "critical", "state",
         "Bir süreç sistem sürecinin adını taşıyor ancak sistem dizini dışından çalışıyor.",
         (("T1036.005", "Masquerading: Match Legitimate Resource Name or Location"),)),
    Rule("proc.office_shell", "Belge uygulamasından komut yorumlayıcısı", "process", "critical", "state",
         "Bir belge veya e-posta uygulaması komut yorumlayıcısı başlattı; zararlı makro veya ek belirtisi.",
         (("T1204.002", "User Execution: Malicious File"), ("T1059", "Command and Scripting Interpreter"))),
    Rule("proc.webshell", "Web sunucusundan komut yorumlayıcısı", "process", "critical", "state",
         "Bir web sunucusu süreci komut yorumlayıcısı başlattı; web kabuğu belirtisi.",
         (("T1505.003", "Server Software Component: Web Shell"),)),
    Rule("proc.double_ext", "Çift uzantılı program", "process", "high", "state",
         "Belge uzantısının ardından çalıştırılabilir uzantı taşıyan bir program çalışıyor.",
         (("T1036.007", "Masquerading: Double File Extension"),)),
    Rule("proc.hidden", "Gizli dosyadan çalışan süreç", "process", "high", "state",
         "Bir süreç, adı nokta ile başlayan gizli bir dosyadan çalışıyor.",
         (("T1564.001", "Hide Artifacts: Hidden Files and Directories"),)),
    Rule("proc.remote", "Uzaktan erişim aracı", "process", "medium", "state",
         "İzleme listesindeki bir uzaktan erişim aracı çalışıyor.",
         (("T1219", "Remote Access Tools"),), ("remote_access_tools",)),
    Rule("corr.dropper", "Geçici dizindeki program internete bağlanıyor", "process", "critical", "state",
         "Geçici dizinden çalışan bir süreç internetteki bir adrese bağlı: indirilip çalıştırılan zararlı yazılım davranışı.",
         (("T1105", "Ingress Tool Transfer"), ("T1071", "Application Layer Protocol"))),
    Rule("corr.outbreak", "Yayılan tehdit", "process", "critical", "state",
         "Aynı zararlı süreç bulgusu birden çok bilgisayarda aynı anda etkin.",
         (("T1021", "Remote Services"),), ("outbreak_hosts",)),
    Rule("corr.chain", "Çok aşamalı saldırı belirtisi", "security", "critical", "state",
         "Bilgisayarın yüksek ve kritik uyarıları bir saldırının birden çok aşamasını (MITRE ATT&CK taktiği) kapsıyor.",
         (), ("chain_tactics",)),
    Rule("net.port", "Şüpheli porta bağlantı", "network", "high", "state",
         "Bir süreç izleme listesindeki bir uzak porta bağlı.",
         (("T1571", "Non-Standard Port"), ("T1071", "Application Layer Protocol")), ("suspicious_ports",)),
    Rule("net.listen", "Riskli servis dinlemede", "network", "medium", "state",
         "Uzaktan erişim sağlayan riskli bir servis dış bağlantı kabul ediyor.",
         (("T1021", "Remote Services"), ("T1133", "External Remote Services")), ("risky_listening_ports",)),
    Rule("net.count", "Aşırı sayıda ağ bağlantısı", "network", "medium", "state",
         "Aktif bağlantı sayısı eşiğin üzerinde.", (("T1046", "Network Service Discovery"),), ("connection_count",)),
    Rule("net.scan", "İç ağ taraması", "network", "high", "state",
         "Bir süreç iç ağdaki çok sayıda bilgisayarın aynı portuna bağlı.",
         (("T1046", "Network Service Discovery"), ("T1021", "Remote Services")), ("scan_hosts",)),
    Rule("net.sweep", "Port taraması", "network", "high", "state",
         "Bir süreç tek bir adresin çok sayıda farklı portuna bağlı.",
         (("T1046", "Network Service Discovery"),), ("sweep_ports",)),
    Rule("net.shell", "Komut yorumlayıcısından ağ bağlantısı", "network", "high", "state",
         "Bir komut yorumlayıcısı (kabuk) doğrudan ağ bağlantısı kurmuş; ters kabuk belirtisi olabilir.",
         (("T1059", "Command and Scripting Interpreter"),)),
    Rule("net.smb", "İnternete dosya paylaşım bağlantısı", "network", "high", "state",
         "Bir süreç internetteki bir adrese SMB bağlantısı kurdu; kimlik bilgisi sızdırabilir.",
         (("T1187", "Forced Authentication"), ("T1048", "Exfiltration Over Alternative Protocol"))),
    Rule("net.inbound", "İnternetten uzaktan erişim oturumu", "network", "high", "state",
         "İnternetteki bir adres bu bilgisayarın uzaktan erişim portuna bağlı.",
         (("T1133", "External Remote Services"),), ("risky_listening_ports",)),
    Rule("net.bindshell", "Komut yorumlayıcısı port dinliyor", "network", "critical", "state",
         "Bir komut yorumlayıcısı dış bağlantı kabul eden bir portu dinliyor (bind shell).",
         (("T1059", "Command and Scripting Interpreter"),)),
    Rule("net.blocked", "Engelli adrese bağlantı", "network", "critical", "state",
         "Bir süreç engelli adresler listesindeki bir adrese veya ağa bağlı.",
         (("T1071", "Application Layer Protocol"),), ("blocked_addresses",)),
    Rule("net.mining", "Kripto para madenciliği belirtisi", "network", "critical", "state",
         "İşlemci yoğun kullanılırken bir süreç madencilik havuzu portuna bağlı.",
         (HIJACKING,), ("mining_ports",)),
    Rule("evt.listen.new", "Yeni dinleme portu", "network", "medium", "event",
         "Bir önceki bildirimde açık olmayan bir port dış bağlantı kabul etmeye başladı.",
         (("T1571", "Non-Standard Port"),)),
    Rule("sec.firewall", "Güvenlik duvarı devre dışı", "security", "high", "state",
         "İşletim sisteminin güvenlik duvarı kapalı.",
         (("T1562.004", "Impair Defenses: Disable or Modify System Firewall"),)),
    Rule("sec.antivirus", "Antivirüs koruması devre dışı", "security", "critical", "state",
         "Antivirüs yazılımı etkin değil.", (DISABLE_TOOLS,)),
    Rule("sec.realtime", "Gerçek zamanlı koruma kapalı", "security", "high", "state",
         "Antivirüs yazılımının gerçek zamanlı koruması kapalı.", (DISABLE_TOOLS,)),
    Rule("sec.definitions", "Antivirüs imzaları güncel değil", "security", "medium", "state",
         "Virüs tanımları eşikten uzun süredir güncellenmemiş.", (), ("definitions_age_days",)),
    Rule("sec.updates", "İşletim sistemi güncellemeleri gecikmiş", "security", "medium", "state",
         "Son güncelleme eşikten uzun süre önce yüklenmiş.", (), ("update_age_days",)),
    Rule("sec.uac", "Kullanıcı Hesabı Denetimi kapalı", "security", "high", "state",
         "Windows Kullanıcı Hesabı Denetimi (UAC) devre dışı.",
         (("T1548.002", "Abuse Elevation Control Mechanism: Bypass User Account Control"),)),
    Rule("sec.autorun", "Geçici dizinden çalışan başlangıç öğesi", "security", "high", "state",
         "Sistem açılışında çalışan bir öğe geçici dosya dizinindeki bir programı gösteriyor.",
         (("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"),)),
    Rule("evt.startup", "Yeni başlangıç öğesi", "security", "medium", "event",
         "Sistem açılışında çalışacak yeni bir öğe eklendi.", (("T1547", "Boot or Logon Autostart Execution"),)),
    Rule("evt.integrity", "Dosya bütünlüğü ihlali", "integrity", "high", "event",
         "İzlenen bir sistem dosyası değiştirildi, silindi veya yeniden oluşturuldu.",
         (("T1565.001", "Data Manipulation: Stored Data Manipulation"),)),
    Rule("evt.integrity.mass", "Toplu dosya değişikliği", "integrity", "critical", "event",
         "Tek bir bildirimde izlenen çok sayıda dosya değişti, silindi veya eklendi.",
         (("T1486", "Data Encrypted for Impact"), ("T1485", "Data Destruction")), ("integrity_burst",)),
    Rule("evt.usb", "Harici depolama aygıtı bağlandı", "usb", "low", "event",
         "Bilgisayara harici bir depolama aygıtı takıldı.",
         (("T1091", "Replication Through Removable Media"), ("T1052", "Exfiltration Over Physical Medium"))),
    Rule("evt.log.audit_cleared", "Güvenlik denetim günlüğü temizlendi", "log", "critical", "event",
         "İşletim sisteminin güvenlik günlüğü temizlendi.", (("T1070.001", "Indicator Removal: Clear Windows Event Logs"),)),
    Rule("evt.log.audit_policy", "Sistem denetim ilkesi değiştirildi", "log", "high", "event",
         "Hangi işlemlerin günlüğe yazılacağını belirleyen ilke değiştirildi.",
         (("T1562.002", "Impair Defenses: Disable Windows Event Logging"),)),
    Rule("evt.log.service", "Yeni sistem servisi", "log", "medium", "event",
         "Bilgisayara yeni bir sistem servisi kuruldu.", (("T1543.003", "Create or Modify System Process: Windows Service"),)),
    Rule("evt.log.account", "Yeni kullanıcı hesabı", "log", "medium", "event",
         "Yeni bir yerel kullanıcı hesabı oluşturuldu.", (("T1136.001", "Create Account: Local Account"),)),
    Rule("evt.log.account_deleted", "Kullanıcı hesabı silindi", "log", "medium", "event",
         "Bir yerel kullanıcı hesabı silindi.", (("T1531", "Account Access Removal"),)),
    Rule("evt.log.privilege", "Yönetici yetkisiyle hassas komut", "log", "medium", "event",
         "Yönetici yetkisiyle, izleme listesindeki bir ifadeyi içeren komut çalıştırıldı.",
         (("T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"),), ("sensitive_commands",)),
    Rule("evt.log.group", "Güvenlik grubuna üye eklendi", "log", "high", "event",
         "Bir güvenlik grubuna yeni üye eklendi.", (("T1098", "Account Manipulation"),)),
    Rule("evt.log.lockout", "Kullanıcı hesabı kilitlendi", "log", "medium", "event",
         "Bir hesap art arda hatalı parola nedeniyle kilitlendi.", (BRUTE_FORCE,)),
    Rule("evt.auth.bruteforce", "Çok sayıda başarısız oturum açma denemesi", "log", "high", "event",
         "Başarısız oturum açma sayısı kısa veya uzun pencerede eşiği aştı.", (BRUTE_FORCE, SPRAYING),
         ("failed_logins", "failed_login_window_minutes", "failed_logins_slow", "failed_login_slow_window_minutes")),
    Rule("evt.auth.distributed", "Dağıtık parola tahmin saldırısı", "log", "critical", "event",
         "Aynı kaynak adres birden çok bilgisayarda başarısız oturum açma denemesi yaptı.",
         (SPRAYING, ("T1110.004", "Credential Stuffing")),
         ("distributed_login_hosts", "distributed_login_attempts", "failed_login_slow_window_minutes")),
    Rule("evt.auth.targeted", "Hesap birçok bilgisayarda deneniyor", "log", "high", "event",
         "Aynı hesapla birden çok bilgisayarda başarısız oturum açma denemesi yapıldı; kaynak adresler farklı olabilir.",
         (BRUTE_FORCE,), ("distributed_login_hosts", "distributed_login_attempts", "failed_login_slow_window_minutes")),
    Rule("evt.auth.success", "Başarısız denemelerin ardından oturum açıldı", "log", "critical", "event",
         "Aynı hesap veya kaynak adres için eşik kadar başarısız denemenin ardından oturum açıldı; parola bulunmuş olabilir.",
         (BRUTE_FORCE, VALID_ACCOUNTS), ("success_after_failures", "failed_login_slow_window_minutes")),
    Rule("evt.session.origin", "Yeni kaynaktan uzak oturum", "session", "medium", "event",
         "Bir kullanıcı bu bilgisayarda daha önce kullanmadığı bir kaynaktan uzak oturum açtı. Öğrenme süresi dolmadan uyarı üretilmez.",
         (VALID_ACCOUNTS, REMOTE_SERVICES), ("session_learning_hours",)),
    Rule("corr.session.spread", "Aynı hesap birçok bilgisayarda uzaktan oturum açtı", "session", "high", "state",
         "Bir hesabın aynı anda uzak oturum açık tuttuğu bilgisayar sayısı eşiğe ulaştı; yanal hareket belirtisi olabilir.",
         (REMOTE_SERVICES,), ("session_spread_hosts",)),
    Rule("evt.account.admin", "Yeni yönetici hesabı", "security", "high", "event",
         "Bir önceki bildirimde yönetici olmayan bir hesap yönetici yetkisine sahip.",
         (("T1136", "Create Account"), ("T1098", "Account Manipulation"))),
    Rule("drift.listening", "Temel durumda olmayan dinleme portu", "network", "medium", "state",
         "Bilgisayar, kaydedilen temel durumunda bulunmayan bir portu dinliyor.",
         (("T1571", "Non-Standard Port"),)),
    Rule("drift.startup", "Temel durumda olmayan başlangıç öğesi", "security", "medium", "state",
         "Sistem açılışında, kaydedilen temel durumda bulunmayan bir öğe çalışıyor.",
         (("T1547", "Boot or Logon Autostart Execution"),)),
    Rule("evt.reboot", "Bilgisayar yeniden başlatıldı", "agent", "low", "event",
         "Bilgisayarın çalışma süresi bir önceki bildirime göre geriledi: bilgisayar yeniden başlatıldı.",
         (("T1529", "System Shutdown/Reboot"),)),
    Rule("evt.host.renamed", "Bilgisayar adı değişti", "agent", "medium", "event",
         "Kayıtlı bir ajan, bilgisayarın adını öncekinden farklı bildirdi."),
    Rule("agent.offline", "Ajan ile bağlantı kesildi", "agent", "high", "state",
         "Bilgisayardan belirlenen süredir veri alınamıyor.", (("T1562", "Impair Defenses"),)),
    Rule("agent.clock", "Bilgisayarın saati sunucuyla uyuşmuyor", "agent", "medium", "state",
         "Bilgisayarın saati ile sunucu saati arasındaki fark eşiğin üzerinde.", (), ("clock_skew_seconds",)),
    Rule("agent.outdated", "Ajan sürümü eski", "agent", "low", "state",
         "Ajan sunucudan eski bir sürümde; yeni toplayıcılar ve düzeltmeler bu bilgisayarda çalışmıyor."),
    Rule("evt.agent.duplicate", "Aynı ajan kimliğini iki bilgisayar kullanıyor", "agent", "high", "event",
         "Çalışma süresi iki farklı açılış zamanı arasında gidip geliyor; ajan kimliği başka bir bilgisayara kopyalanmış olabilir.",
         (("T1078", "Valid Accounts"),)),
    Rule("ioc", "Gösterge listesiyle eşleşme", "security", "high", "state",
         "Etkin bir bağlantı, süreç veya oturum gösterge listesindeki bir değerle eşleşiyor. Önem derecesi göstergeden gelir.",
         (("T1071", "Application Layer Protocol"),)),
    Rule("evt.ioc", "Olay kaydında gösterge eşleşmesi", "security", "high", "event",
         "Bir olay kaydındaki adres, hesap veya dosya özeti gösterge listesinde yer alıyor.",
         (("T1071", "Application Layer Protocol"),)),
    Rule("evt.custom", "Kuruma özel kural", "custom", "medium", "event",
         "Yöneticinin Otomasyon sayfasında tanımladığı bir kuralın koşulları gerçekleşti."),
    Rule("software.forbidden", "Yasak program kurulu", "security", "medium", "state",
         "Bilgisayarda, yazılım ilkesinde yasaklanan bir program kurulu. Önem derecesi ilkeden gelir."),
    Rule("software.outdated", "İzin verilenden eski sürüm", "security", "medium", "state",
         "Kurulu bir programın sürümü, yazılım ilkesinde belirlenen en düşük sürümün altında. Önem derecesi ilkeden gelir."),
    Rule("evt.software.wave", "Program birçok bilgisayara kuruldu", "security", "medium", "event",
         "Aynı program kısa sürede birden çok bilgisayara kuruldu.",
         (("T1072", "Software Deployment Tools"),), ("software_wave_hosts", "software_wave_hours")),
    Rule("evt.account.wave", "Aynı yönetici hesabı birçok bilgisayarda", "security", "critical", "event",
         "Aynı adlı yeni yönetici hesabı bir gün içinde birden çok bilgisayarda ortaya çıktı.",
         (("T1136.001", "Create Account: Local Account"),), ("outbreak_hosts",)),
    Rule("agent.collector", "Ajan toplayıcısı çalışmıyor", "agent", "medium", "state",
         "Ajanın bir veri toplayıcısı hata veriyor; bilgisayar bu alanda izlenemiyor."),
)

_BY_LENGTH = sorted(RULES, key=lambda rule: len(rule.key), reverse=True)


def rule_family(rule_key: str) -> str:
    """The part of a rule key that names the rule, without the object it fired for."""
    return rule_key.split(":", 1)[0]


def find_rule(rule_key: str) -> Rule | None:
    family = rule_family(rule_key)
    return next((rule for rule in _BY_LENGTH if family == rule.key or family.startswith(rule.key + ".")), None)


def mitre_for(rule_key: str) -> list[dict[str, str]]:
    rule = find_rule(rule_key)
    return [{"id": technique, "name": name} for technique, name in rule.mitre] if rule else []


def tactics_for(rule_key: str) -> list[str]:
    """The ATT&CK tactics of the techniques a rule is mapped to, without repetition."""
    rule = find_rule(rule_key)
    if not rule:
        return []
    found = [TECHNIQUE_TACTIC.get(technique.split(".", 1)[0]) for technique, _ in rule.mitre]
    return list(dict.fromkeys(tactic for tactic in found if tactic))


def matrix(active: dict[str, int], recent: dict[str, int]) -> list[dict[str, Any]]:
    """The catalogue laid out as an ATT&CK matrix: per tactic its techniques, per technique its rules.

    active and recent give the number of active alerts and of alerts opened recently, per rule.
    """
    columns = []
    for tactic, title in TACTICS.items():
        techniques: dict[str, dict[str, Any]] = {}
        for rule in RULES:
            for technique, name in rule.mitre:
                if TECHNIQUE_TACTIC.get(technique.split(".", 1)[0]) != tactic:
                    continue
                entry = techniques.setdefault(technique, {"id": technique, "name": name, "rules": [], "active": 0, "recent": 0})
                entry["rules"].append({"key": rule.key, "title": rule.title, "severity": rule.severity})
                entry["active"] += active.get(rule.key, 0)
                entry["recent"] += recent.get(rule.key, 0)
        items = sorted(techniques.values(), key=lambda item: item["id"])
        columns.append({
            "id": tactic, "title": title, "techniques": items,
            "active": sum(item["active"] for item in items), "recent": sum(item["recent"] for item in items),
        })
    return columns


def catalogue(thresholds: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    for rule in RULES:
        item = asdict(rule)
        item["mitre"] = [{"id": technique, "name": name} for technique, name in rule.mitre]
        item["settings"] = {key: thresholds.get(key) for key in rule.settings}
        items.append(item)
    return items
