"""Rule based and statistical evaluation of the data an agent reports.

Every rule produces a Finding identified by a rule key. Keys are grouped by
prefix: findings under a "state" prefix describe a condition that is either
present or absent on each evaluation, so their alerts are closed automatically
once the condition clears. Findings under "evt." describe something that
happened once and stay open until an operator handles them.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import ops, rules, sanitize
from .models import Alert, Event, Host, Snapshot, utcnow
from .series import Series, as_series, centre_and_spread

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 4, "info": 0}
TEMP_DIR_MARKERS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "/tmp/", "/var/tmp/", "/dev/shm/")
# Swap that stays full while memory is free is left over from an earlier peak; it counts only under pressure.
SWAP_MEMORY_PRESSURE = 75.0
# Windows system processes and the directories their image is loaded from.
WINDOWS_SYSTEM_PROCESSES = frozenset({
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "explorer.exe",
})
WINDOWS_SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\")
# The same for Unix: daemons that are installed by the system and never run from a user writable place.
UNIX_SYSTEM_PROCESSES = frozenset({"sshd", "systemd", "cron", "crond", "init", "launchd", "auditd", "rsyslogd"})
UNIX_SYSTEM_DIRS = ("/usr/", "/sbin/", "/bin/", "/lib/", "/lib64/", "/system/", "/nix/", "/snap/", "/opt/")
# Command interpreters. They read and run commands; a network connection of their own is unusual.
SHELL_PROCESSES = frozenset({
    "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "dash", "ksh", "wscript", "cscript", "mshta", "regsvr32",
    "rundll32",
})


@dataclass
class Finding:
    rule_key: str
    category: str
    severity: str
    title: str
    description: str
    details: dict[str, Any] = field(default_factory=dict)


def _num(value: Any, default: float = 0.0) -> float:
    """A finite number; text, NaN and infinity count as the default so that no rule compares against them."""
    return sanitize.number(value, default)


def _is_external(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


# Programs that open documents and mail. A command interpreter started by one of them ran from a document.
OFFICE_PROCESSES = frozenset({
    "winword", "excel", "powerpnt", "outlook", "msaccess", "onenote", "acrord32", "acrobat", "soffice", "wps",
})
# Programs that answer requests from the network. A command interpreter below one of them is a web shell.
WEB_SERVER_PROCESSES = frozenset({"nginx", "apache2", "httpd", "w3wp", "php-fpm", "php-cgi", "tomcat", "iisexpress", "lighttpd", "caddy"})
# A document extension followed by an executable one: the name is meant to be mistaken for the document.
DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|mp[34])\.(exe|scr|com|bat|cmd|pif|js|vbs|hta|lnk)$"
)
# File sharing between Windows computers. It belongs inside a network and never on the internet.
SMB_PORTS = frozenset({139, 445})
# Mining keeps the processor busy for as long as it runs; a pool port alone is too common a number.
MINING_CPU = 70.0
# Rule families whose appearance on several computers at once means that something is spreading.
OUTBREAK_FAMILIES = ("proc.suspicious", "proc.masquerade", "proc.webshell", "proc.office_shell", "proc.double_ext")
# Severities that count as a stage of an attack chain.
CHAIN_SEVERITIES = ("high", "critical")


def _is_public(address: str) -> bool:
    """An address that is routed on the internet."""
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _base(name: Any) -> str:
    """A process name in lower case without the .exe ending, as the watch lists hold it."""
    return str(name or "").lower().removesuffix(".exe")


def _networks(entries: Any) -> list[Any]:
    """The addresses and ranges of a watch list; an entry that is neither is left out."""
    networks = []
    for entry in entries or []:
        try:
            networks.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            continue
    return networks


def _is_internal(address: str) -> bool:
    """An address inside a private network: where a compromised computer looks for the next one."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private and not (ip.is_loopback or ip.is_link_local or ip.is_unspecified)


def deviation(value: float, centre: float, spread: float) -> float:
    """Distance of a value from the centre of a baseline, in units of the baseline's spread.

    A floor on the spread keeps a flat baseline from flagging trivial changes.
    """
    return (value - centre) / max(spread, abs(centre) * 0.1, 1.0)


def _zscore(value: float, history: list[float], robust: bool = False) -> float:
    """The deviation of a value from a baseline given as a list of values.

    The classical form uses the mean and the standard deviation. The robust form uses the median and
    the scaled median absolute deviation, which outlying samples inside the baseline barely move.
    """
    if len(history) < 2:
        return 0.0
    return deviation(value, *centre_and_spread(history, robust))


def sustained_zscore(candidates: list[float], baseline: list[float], robust: bool = False) -> float:
    """The z score that every one of the consecutive candidate samples reaches.

    Taking the smallest score makes a deviation count only when it persists: a
    single outlying sample between normal ones scores low, however large it is.
    """
    return min(_zscore(value, baseline, robust) for value in candidates)


def performance_findings(metrics: dict, history: list[Any] | Series, t: dict) -> list[Finding]:
    """history is ordered newest first and does not include the current sample.

    It is either a list whose items expose the cpu, mem, net_sent_rate and process_count attributes,
    or a Series that answers the same questions from running sums (see series.py).
    """
    findings: list[Finding] = []
    series = as_series(history)
    window = max(int(t["sustained_samples"]) - 1, 0)
    recent = series.newest(window)

    def sustained(current: float, attr: str, limit: float) -> bool:
        if current < limit or len(recent) < window:
            return False
        return all(getattr(sample, attr) >= limit for sample in recent)

    cpu = _num(metrics.get("cpu_percent"))
    mem = _num(metrics.get("mem_percent"))
    if sustained(cpu, "cpu", t["cpu_percent"]):
        findings.append(Finding(
            "perf.cpu", "performance", "medium", "Yüksek işlemci kullanımı",
            f"İşlemci kullanımı art arda {t['sustained_samples']} ölçümde %{t['cpu_percent']} eşiğinin üzerinde (%{cpu:.0f}).",
            {"value": cpu, "threshold": t["cpu_percent"]},
        ))
    if sustained(mem, "mem", t["memory_percent"]):
        findings.append(Finding(
            "perf.memory", "performance", "medium", "Yüksek bellek kullanımı",
            f"Bellek kullanımı art arda {t['sustained_samples']} ölçümde %{t['memory_percent']} eşiğinin üzerinde (%{mem:.0f}).",
            {"value": mem, "threshold": t["memory_percent"]},
        ))

    for disk in metrics.get("disks") or []:
        percent = _num(disk.get("percent"))
        if percent >= t["disk_percent"]:
            mount = str(disk.get("mount", ""))
            findings.append(Finding(
                f"perf.disk:{mount}", "performance", "high" if percent >= 97 else "medium",
                f"Disk dolmak üzere: {mount}",
                f"{mount} biriminin doluluk oranı %{percent:.0f}.",
                {"mount": mount, "value": percent, "threshold": t["disk_percent"]},
            ))

    temperature = metrics.get("temperature_c")
    if temperature is not None and _num(temperature) >= t["temperature_c"]:
        findings.append(Finding(
            "perf.temperature", "performance", "high", "Yüksek donanım sıcaklığı",
            f"Ölçülen sıcaklık {_num(temperature):.0f} °C, eşik {t['temperature_c']} °C.",
            {"value": _num(temperature), "threshold": t["temperature_c"]},
        ))

    swap = _num(metrics.get("swap_percent"))
    if _num(metrics.get("swap_total")) > 0 and swap >= t["swap_percent"] and mem >= SWAP_MEMORY_PRESSURE:
        findings.append(Finding(
            "perf.swap", "performance", "low", "Takas alanı tükeniyor",
            f"Takas alanının %{swap:.0f} kadarı dolu, bellek kullanımı %{mem:.0f}. Takas alanı tükendiğinde işletim "
            "sistemi süreçleri sonlandırmaya başlar.",
            {"value": swap, "threshold": t["swap_percent"], "memory": mem},
        ))

    gpu = sanitize.mapping(metrics.get("gpu"))
    gpu_temperature = sanitize.optional_number(gpu.get("temperature_c"))
    if gpu_temperature is not None and gpu_temperature >= t["gpu_temperature_c"]:
        findings.append(Finding(
            "perf.gpu_temperature", "performance", "high", "Yüksek ekran kartı sıcaklığı",
            f"Ekran kartı sıcaklığı {gpu_temperature:.0f} °C, eşik {t['gpu_temperature_c']} °C. Sürekli yüksek sıcaklık "
            "izinsiz kripto para madenciliğinin belirtisi olabilir.",
            {"value": gpu_temperature, "threshold": t["gpu_temperature_c"], "gpu": gpu.get("name")},
        ))

    battery = sanitize.mapping(metrics.get("battery"))
    charge = sanitize.optional_number(battery.get("percent"))
    if battery.get("plugged") is False and charge is not None and charge <= t["battery_percent"]:
        findings.append(Finding(
            "perf.battery", "performance", "low", "Pil seviyesi düşük",
            f"Bilgisayar pilden çalışıyor ve pil seviyesi %{charge:.0f}. Kapanırsa izleme kesintiye uğrar.",
            {"value": charge, "threshold": t["battery_percent"]},
        ))

    uptime = sanitize.optional_number(metrics.get("uptime_seconds"))
    if uptime is not None and uptime >= float(t["uptime_days"]) * 86400:
        findings.append(Finding(
            "perf.uptime", "performance", "low", "Bilgisayar uzun süredir yeniden başlatılmadı",
            f"Bilgisayar {uptime / 86400:.0f} gündür kesintisiz çalışıyor. Yeniden başlatma gerektiren güvenlik "
            "güncellemeleri uygulanmamış olabilir.",
            {"days": round(uptime / 86400, 1), "threshold": t["uptime_days"]},
        ))

    # The newest samples are the candidates under test, so they are kept out of the baseline they are
    # compared against. Like the threshold rules above, a deviation must persist for sustained_samples
    # consecutive samples; otherwise every brief, harmless peak would open and close an alert.
    robust = bool(t.get("robust_baseline"))
    if len(series) - len(recent) >= max(int(t["baseline_min_samples"]), 2) and len(recent) == window:
        checks = [
            ("cpu", cpu, "cpu", "İşlemci kullanımı", 50.0, "%{:.0f}"),
            ("memory", mem, "mem", "Bellek kullanımı", 50.0, "%{:.0f}"),
            ("upload", _num(metrics.get("net_sent_rate")), "net_sent_rate", "Giden ağ trafiği", 1_000_000.0, "{:.0f} B/sn"),
            ("processes", _num(metrics.get("process_count")), "process_count", "Süreç sayısı", 50.0, "{:.0f}"),
        ]
        for key, current, attr, label, floor, fmt in checks:
            candidates = [current] + [float(getattr(sample, attr)) for sample in recent]
            # The floor ignores deviations that are statistically large but operationally irrelevant.
            if min(candidates) < floor or series.available(attr) - window < max(int(t["baseline_min_samples"]), 2):
                continue
            # Every candidate must deviate: the smallest score decides (see sustained_zscore).
            mean, spread = series.centre_and_spread(attr, window, robust)
            z = min(deviation(value, mean, spread) for value in candidates)
            if z >= float(t["zscore"]):
                findings.append(Finding(
                    f"anomaly.{key}", "anomaly", "high" if z >= float(t["zscore"]) * 2 else "medium",
                    f"Olağan dışı davranış: {label.replace('İ', 'i').lower()}",
                    f"{label} art arda {len(candidates)} ölçümdür olağan seviyenin belirgin biçimde üzerinde. "
                    f"Güncel değer {fmt.format(current)}, son dönem ortalaması {fmt.format(mean)} (z = {z:.1f}).",
                    {"value": current, "baseline_mean": round(mean, 2), "zscore": round(z, 2), "samples": len(candidates)},
                ))
    return findings


# A restart is recognized when the uptime falls by more than this; smaller steps are clock adjustments.
REBOOT_MARGIN_SECONDS = 60


def reboot_finding(previous: Any, metrics: dict) -> Finding | None:
    """The host was restarted between two reports: its uptime is lower than the one it reported before."""
    before = sanitize.optional_number(sanitize.mapping(previous).get("uptime_seconds"))
    uptime = sanitize.optional_number(metrics.get("uptime_seconds"))
    if before is None or uptime is None or uptime >= before - REBOOT_MARGIN_SECONDS:
        return None
    return Finding(
        "evt.reboot", "agent", "low", "Bilgisayar yeniden başlatıldı",
        f"Bilgisayar {before / 3600:.1f} saatlik çalışmanın ardından yeniden başlatıldı. Planlı bir işlem değilse "
        "nedenini inceleyin.",
        {"previous_uptime_seconds": round(before), "uptime_seconds": round(uptime)},
    )


# Two moments of start of one computer differ by less than this, whatever its clock and the network do.
BOOT_TOLERANCE_SECONDS = 120


def uptime_jumped(previous: Any, metrics: dict, elapsed: Any) -> bool:
    """The uptime grew by more than the time that passed, which one running computer cannot do."""
    before = sanitize.optional_number(sanitize.mapping(previous).get("uptime_seconds"))
    uptime = sanitize.optional_number(metrics.get("uptime_seconds"))
    if before is None or uptime is None or elapsed is None:
        return False
    return uptime - before > elapsed.total_seconds() + BOOT_TOLERANCE_SECONDS


def duplicate_agent_finding(restart: Any, metrics: dict, now: Any) -> Finding | None:
    """A computer "restarted" and is now back at the start time it had before: two computers share one identity.

    restart is the last restart that was noticed, as (time, uptime before it).
    """
    uptime = sanitize.optional_number(metrics.get("uptime_seconds"))
    if restart is None or uptime is None:
        return None
    noticed, before = restart
    started_then, started_now = noticed - timedelta(seconds=before), now - timedelta(seconds=uptime)
    if abs((started_now - started_then).total_seconds()) > BOOT_TOLERANCE_SECONDS:
        return None
    return Finding(
        "evt.agent.duplicate", "agent", "high", "Aynı ajan kimliğini iki bilgisayar kullanıyor",
        "Bildirilen çalışma süresi iki farklı açılış zamanı arasında gidip geliyor. Ajanın durum dosyası veya kurulu bir disk "
        "görüntüsü başka bir bilgisayara kopyalanmış olabilir; iki bilgisayarın verisi tek kayıtta karışır.",
        {"uptime_seconds": round(uptime), "other_uptime_seconds": round(before)},
    )


async def last_restart(db: AsyncSession, host_id: str, now: Any) -> tuple[Any, float] | None:
    """When the last restart of a host within an hour was noticed, with its uptime before it."""
    alert = await db.scalar(
        select(Alert).where(Alert.host_id == host_id, Alert.rule_key == "evt.reboot", Alert.last_seen >= now - timedelta(hours=1))
        .order_by(Alert.last_seen.desc()).limit(1)
    )
    before = sanitize.optional_number(sanitize.mapping(alert.details).get("previous_uptime_seconds")) if alert else None
    return (alert.last_seen, before) if alert is not None and before is not None else None


def agent_version_finding(version: str, server: str) -> Finding | None:
    """The agent is older than the server. The last part of the number does not count: it only carries corrections."""
    def release(value: str) -> tuple[int, ...]:
        return tuple(int(part) for part in re.findall(r"\d+", value)[:2])

    if len(release(version)) < 2 or release(version) >= release(server):
        return None
    return Finding(
        "agent.outdated", "agent", "low", "Ajan sürümü eski",
        f"Ajanın sürümü {version}, sunucununki {server}. Yeni sürümün toplayıcıları ve düzeltmeleri bu bilgisayarda çalışmıyor.",
        {"version": version, "server_version": server},
    )


def hostname_finding(previous: str, current: str) -> Finding | None:
    """The computer reports another name than the one it was registered with."""
    if not previous or not current or previous == "bilinmiyor" or previous.lower() == current.lower():
        return None
    return Finding(
        "evt.host.renamed", "agent", "medium", f"Bilgisayar adı değişti: {current}",
        f"Bilgisayarın adı '{previous}' iken '{current}' olarak bildirildi. Ad değişikliği planlı değilse ajan "
        "kimliğinin başka bir bilgisayara kopyalanmış olabileceğini değerlendirin.",
        {"previous": previous, "current": current},
    )


def _masquerades(lowered: str, exe: str) -> bool:
    """A process that carries the name of a system process but runs from somewhere else."""
    path = exe.lower().replace("\\\\", "\\")
    if lowered in WINDOWS_SYSTEM_PROCESSES and "\\" in path:
        if lowered == "explorer.exe" and path.endswith("\\windows\\explorer.exe"):
            return False
        return not any(folder in path for folder in WINDOWS_SYSTEM_DIRS)
    if lowered in UNIX_SYSTEM_PROCESSES and path.startswith("/"):
        return not path.startswith(UNIX_SYSTEM_DIRS)
    return False


def process_findings(processes: list[dict], t: dict) -> list[Finding]:
    findings: dict[str, Finding] = {}
    suspicious = [name.lower() for name in t["suspicious_processes"]]
    for proc in processes:
        name = str(proc.get("name") or "")
        lowered = name.lower()
        exe = str(proc.get("exe") or "")
        match = next((s for s in suspicious if s in lowered), None)
        if match:
            findings[f"proc.suspicious:{lowered}"] = Finding(
                f"proc.suspicious:{lowered}", "process", "critical", f"Şüpheli süreç: {name}",
                f"İzleme listesindeki '{match}' ifadesiyle eşleşen bir süreç çalışıyor (PID {proc.get('pid')}).",
                {"pid": proc.get("pid"), "name": name, "exe": exe, "user": proc.get("user")},
            )
        elif exe and _masquerades(lowered, exe):
            findings[f"proc.masquerade:{lowered}"] = Finding(
                f"proc.masquerade:{lowered}", "process", "critical", f"Sistem süreci taklidi: {name}",
                f"{name} bir sistem sürecinin adını taşıyor ancak beklenen sistem dizininden çalışmıyor: {exe}",
                {"pid": proc.get("pid"), "name": name, "exe": exe, "user": proc.get("user")},
            )
        elif exe and any(marker in exe.lower().replace("\\\\", "\\") for marker in TEMP_DIR_MARKERS):
            findings[f"proc.tempdir:{lowered}"] = Finding(
                f"proc.tempdir:{lowered}", "process", "medium", f"Geçici dizinden çalışan süreç: {name}",
                f"Süreç geçici bir dizinden başlatılmış: {exe}",
                {"pid": proc.get("pid"), "name": name, "exe": exe, "user": proc.get("user")},
            )
    remote_tools = [str(name).lower() for name in t["remote_access_tools"]]
    names = {proc.get("pid"): str(proc.get("name") or "") for proc in processes}
    for proc in processes:
        name = str(proc.get("name") or "")
        lowered = name.lower()
        exe = str(proc.get("exe") or "")
        details = {"pid": proc.get("pid"), "name": name, "exe": exe, "user": proc.get("user")}
        if _base(name) in SHELL_PROCESSES:
            parent = names.get(proc.get("ppid"), "")
            origin = _base(parent)
            if origin in OFFICE_PROCESSES:
                key = f"proc.office_shell:{parent.lower()}"
                findings[key] = Finding(
                    key, "process", "critical", f"Belge uygulamasından komut yorumlayıcısı: {parent}",
                    f"{parent} uygulaması {name} sürecini başlattı (PID {proc.get('pid')}). Belge ve e-posta uygulamalarının "
                    "komut yorumlayıcısı başlatması, zararlı makro veya ek çalıştırıldığını gösterir.",
                    {**details, "parent": parent, "ppid": proc.get("ppid")},
                )
            elif origin in WEB_SERVER_PROCESSES or origin.startswith("php-fpm"):
                key = f"proc.webshell:{parent.lower()}"
                findings[key] = Finding(
                    key, "process", "critical", f"Web sunucusundan komut yorumlayıcısı: {parent}",
                    f"{parent} web sunucusu süreci {name} sürecini başlattı (PID {proc.get('pid')}). Sunucuya yerleştirilmiş "
                    "bir web kabuğu üzerinden komut çalıştırılıyor olabilir.",
                    {**details, "parent": parent, "ppid": proc.get("ppid")},
                )
        if DOUBLE_EXTENSION.search(lowered):
            findings[f"proc.double_ext:{lowered}"] = Finding(
                f"proc.double_ext:{lowered}", "process", "high", f"Çift uzantılı program: {name}",
                f"{name} bir belge gibi görünen ada sahip çalıştırılabilir bir dosya (PID {proc.get('pid')}).", details,
            )
        if exe.startswith("/") and exe.rsplit("/", 1)[-1].startswith("."):
            findings[f"proc.hidden:{lowered}"] = Finding(
                f"proc.hidden:{lowered}", "process", "high", f"Gizli dosyadan çalışan süreç: {name}",
                f"Süreç, adı nokta ile başlayan gizli bir dosyadan çalışıyor: {exe}", details,
            )
        tool = next((entry for entry in remote_tools if entry and entry in lowered), None)
        if tool:
            findings[f"proc.remote:{lowered}"] = Finding(
                f"proc.remote:{lowered}", "process", "medium", f"Uzaktan erişim aracı: {name}",
                f"İzleme listesindeki '{tool}' ifadesiyle eşleşen bir uzaktan erişim aracı çalışıyor (PID {proc.get('pid')}). "
                "Kurumun kullandığı bir araç değilse kaldırın.",
                details,
            )
    return list(findings.values())


def dropper_findings(processes: list[dict], connections: list[dict]) -> list[Finding]:
    """A program that runs from a temporary directory and talks to the internet: it was dropped and calls home."""
    temporary = {}
    for proc in processes:
        exe = str(proc.get("exe") or "")
        if exe and any(marker in exe.lower().replace("\\\\", "\\") for marker in TEMP_DIR_MARKERS):
            temporary[proc.get("pid")] = (str(proc.get("name") or ""), exe)
    findings: dict[str, Finding] = {}
    for conn in connections:
        remote_ip = str(conn.get("remote_ip") or "")
        if conn.get("pid") not in temporary or not _is_public(remote_ip):
            continue
        name, exe = temporary[conn.get("pid")]
        key = f"corr.dropper:{name.lower()}"
        findings[key] = Finding(
            key, "process", "critical", f"Geçici dizindeki program internete bağlanıyor: {name}",
            f"{exe} geçici bir dizinden çalışıyor ve {remote_ip}:{conn.get('remote_port')} adresine bağlı. İndirilip "
            "çalıştırılan ve komuta sunucusuyla haberleşen bir zararlı yazılımın davranışıdır.",
            {"pid": conn.get("pid"), "name": name, "exe": exe, "remote_ip": remote_ip, "remote_port": conn.get("remote_port")},
        )
    return list(findings.values())


def outbreak_candidates(findings: list[Finding]) -> list[str]:
    """Rule keys among the findings that are worth looking up on the other hosts."""
    return [f.rule_key for f in findings if rules.rule_family(f.rule_key) in OUTBREAK_FAMILIES]


def outbreak_findings(found: list[Finding], other_hosts: dict[str, int], t: dict) -> list[Finding]:
    """The same malicious process on several computers: each alert alone hides that it is spreading.

    other_hosts gives, per rule key, on how many other hosts an alert of that key is active.
    """
    findings = []
    for finding in found:
        hosts = other_hosts.get(finding.rule_key, 0) + 1
        if rules.rule_family(finding.rule_key) not in OUTBREAK_FAMILIES or hosts < int(t["outbreak_hosts"]):
            continue
        findings.append(Finding(
            f"corr.outbreak:{finding.rule_key}", "process", "critical", f"Yayılan tehdit: {finding.title}",
            f"Aynı bulgu ({finding.title}) {hosts} bilgisayarda aynı anda etkin. Tehdit ağ içinde yayılıyor olabilir; "
            "etkilenen bilgisayarları ağdan ayırmayı değerlendirin.",
            {"rule": finding.rule_key, "hosts": hosts, "threshold": t["outbreak_hosts"]},
        ))
    return findings


def account_wave_findings(found: list[Finding], other_hosts: dict[str, int], t: dict) -> list[Finding]:
    """The same new administrator account on several computers: how someone keeps a way back into a network."""
    findings = []
    for finding in found:
        hosts = other_hosts.get(finding.rule_key, 0) + 1
        if hosts < int(t["outbreak_hosts"]):
            continue
        user = str(finding.details.get("user"))
        findings.append(Finding(
            f"evt.account.wave:{user.lower()}", "security", "critical", f"Aynı yönetici hesabı birçok bilgisayarda: {user}",
            f"{user} hesabı son 24 saatte {hosts} bilgisayarda yönetici yetkisiyle ortaya çıktı. Planlı bir dağıtım değilse "
            "saldırganın kalıcılık için açtığı bir hesap olabilir.",
            {"user": user, "hosts": hosts, "threshold": t["outbreak_hosts"]},
        ))
    return findings


async def load_account_wave(db: AsyncSession, host_id: str, rule_keys: list[str]) -> dict[str, int]:
    """Per rule key of a new administrator: on how many other hosts it was raised within a day, also if closed since."""
    rows = await db.execute(
        select(Alert.rule_key, func.count(func.distinct(Alert.host_id)))
        .where(Alert.rule_key.in_(rule_keys), Alert.host_id != host_id, Alert.first_seen >= utcnow() - timedelta(hours=24))
        .group_by(Alert.rule_key)
    )
    return {rule_key: int(count) for rule_key, count in rows}


# An image update installs hundreds of programs at once; the first ones are enough to notice it.
WAVE_PROGRAMS = 50
WAVE_FINDINGS = 5


def software_wave_findings(installed: list[str], other_hosts: dict[str, int], t: dict) -> list[Finding]:
    """A program that appeared on several computers within a short time, whoever distributed it."""
    findings = []
    for name in installed[:WAVE_PROGRAMS]:
        hosts = other_hosts.get(name.lower(), 0) + 1
        if hosts < int(t["software_wave_hosts"]):
            continue
        hours = int(t["software_wave_hours"])
        findings.append(Finding(
            f"evt.software.wave:{name.lower()}", "security", "medium", f"Program birçok bilgisayara kuruldu: {name}",
            f"{name} son {hours} saatte {hosts} bilgisayara kuruldu. Kurumun kendi dağıtımı değilse toplu yayılmanın belirtisi olabilir.",
            {"program": name, "hosts": hosts, "threshold": t["software_wave_hosts"], "window_hours": hours},
        ))
    return findings[:WAVE_FINDINGS]


async def load_software_wave(db: AsyncSession, host_id: str, installed: list[str], hours: int) -> dict[str, int]:
    """Per program (in lower case): on how many other hosts it was installed within the last hours."""
    name = func.lower(Event.details["name"].astext)
    rows = await db.execute(
        select(name, func.count(func.distinct(Event.host_id)))
        .where(
            Event.category == "software", Event.ts >= utcnow() - timedelta(hours=hours), Event.host_id != host_id,
            Event.details["action"].astext == "installed", name.in_([item.lower() for item in installed[:WAVE_PROGRAMS]]),
        )
        .group_by(name)
    )
    return {str(program): int(count) for program, count in rows}


async def load_outbreak_hosts(db: AsyncSession, host_id: str, rule_keys: list[str]) -> dict[str, int]:
    """Per rule key: the number of other hosts on which an alert of that key is active."""
    if not rule_keys:
        return {}
    rows = await db.execute(
        select(Alert.rule_key, func.count(func.distinct(Alert.host_id)))
        .where(Alert.rule_key.in_(rule_keys), Alert.host_id != host_id, Alert.status.in_(("open", "acknowledged")))
        .group_by(Alert.rule_key)
    )
    return {rule_key: int(count) for rule_key, count in rows}


def chain_finding(alerts: list[tuple[str, str]], t: dict) -> Finding | None:
    """Serious alerts of one host that together cover several stages of an attack.

    alerts holds (rule key, severity) of the active alerts. Each alert alone may have an innocent
    explanation; access, persistence and impact on the same computer at the same time rarely do.
    """
    stages: dict[str, list[str]] = {}
    for rule_key, severity in alerts:
        if severity not in CHAIN_SEVERITIES or rule_key.startswith("corr.chain"):
            continue
        for tactic in rules.tactics_for(rule_key):
            stages.setdefault(tactic, []).append(rule_key)
    if len(stages) < int(t["chain_tactics"]):
        return None
    ordered = [tactic for tactic in rules.TACTICS if tactic in stages]
    names = ", ".join(rules.TACTICS[tactic] for tactic in ordered)
    return Finding(
        "corr.chain", "security", "critical", "Çok aşamalı saldırı belirtisi",
        f"Bilgisayardaki etkin uyarılar bir saldırının {len(ordered)} farklı aşamasını kapsıyor: {names}. Uyarıları tek "
        "tek değil, birbirine bağlı bir olay olarak inceleyin.",
        {"tactics": ordered, "threshold": t["chain_tactics"], "rules": {tactic: sorted(set(stages[tactic]))[:5] for tactic in ordered}},
    )


def network_findings(connections: list[dict], listening: list[dict], t: dict, cpu: float | None = None) -> list[Finding]:
    """cpu is the latest processor reading of the host, when one is known."""
    findings: dict[str, Finding] = {}
    blocked = _networks(t["blocked_addresses"])
    mining_ports = set(t["mining_ports"])
    inbound_ports = set(t["risky_listening_ports"])
    for conn in connections:
        remote_ip = str(conn.get("remote_ip") or "")
        remote_port = int(_num(conn.get("remote_port")))
        local_port = int(_num(conn.get("local_port")))
        process = str(conn.get("process") or "bilinmiyor")
        details = {"remote_ip": remote_ip, "remote_port": remote_port, "process": process, "pid": conn.get("pid")}
        if blocked:
            try:
                target = ipaddress.ip_address(remote_ip)
            except ValueError:
                target = None
            if target is not None and any(target.version == network.version and target in network for network in blocked):
                findings[f"net.blocked:{remote_ip}"] = Finding(
                    f"net.blocked:{remote_ip}", "network", "critical", f"Engelli adrese bağlantı: {remote_ip}",
                    f"{process} süreci engelli adresler listesindeki {remote_ip}:{remote_port} adresine bağlı.", details,
                )
        if not _is_public(remote_ip):
            continue
        if remote_port in SMB_PORTS:
            key = f"net.smb:{process.lower()}"
            findings[key] = Finding(
                key, "network", "high", f"İnternete dosya paylaşım bağlantısı: {process}",
                f"{process} süreci internetteki {remote_ip}:{remote_port} adresine SMB bağlantısı kurdu. Bu bağlantı "
                "oturum kimlik bilgilerini karşı tarafa sızdırabilir.",
                details,
            )
        if local_port in inbound_ports:
            key = f"net.inbound:{local_port}"
            findings[key] = Finding(
                key, "network", "high", f"İnternetten uzaktan erişim oturumu: port {local_port}",
                f"İnternetteki {remote_ip} adresi bu bilgisayarın {local_port} numaralı uzaktan erişim portuna bağlı.",
                {**details, "local_port": local_port},
            )
        if cpu is not None and cpu >= MINING_CPU and remote_port in mining_ports:
            key = f"net.mining:{remote_port}:{process.lower()}"
            findings[key] = Finding(
                key, "network", "critical", f"Kripto para madenciliği belirtisi: {process}",
                f"{process} süreci bir madencilik havuzu portuna ({remote_ip}:{remote_port}) bağlı ve işlemci kullanımı "
                f"%{cpu:.0f}. Bilgisayarın kaynakları izinsiz madencilik için kullanılıyor olabilir.",
                {**details, "cpu": cpu},
            )
    for sock in listening:
        address = str(sock.get("ip") or "")
        port = int(_num(sock.get("port")))
        if _base(sock.get("process")) in SHELL_PROCESSES and port and not address.startswith("127.") and address != "::1":
            key = f"net.bindshell:{port}"
            findings[key] = Finding(
                key, "network", "critical", f"Komut yorumlayıcısı port dinliyor: {port}",
                f"{sock.get('process')} süreci {address}:{port} üzerinde bağlantı bekliyor. Bağlanan kişi bu bilgisayarda "
                "komut çalıştırabilir (bind shell).",
                {"port": port, "ip": address, "process": sock.get("process"), "pid": sock.get("pid")},
            )
    ports = set(t["suspicious_ports"])
    for conn in connections:
        remote_ip = str(conn.get("remote_ip") or "")
        remote_port = int(_num(conn.get("remote_port")))
        if remote_port in ports and _is_external(remote_ip):
            process = str(conn.get("process") or "bilinmiyor")
            key = f"net.port:{remote_port}:{process.lower()}"
            findings[key] = Finding(
                key, "network", "high", f"Şüpheli porta bağlantı: {remote_port}",
                f"{process} süreci {remote_ip}:{remote_port} adresine bağlı. Bu port izleme listesinde yer alıyor.",
                {"remote_ip": remote_ip, "remote_port": remote_port, "process": process, "pid": conn.get("pid")},
            )

    # One process reaching many internal computers on one port, or many ports of one computer, is
    # looking for something to connect to. Both counts are taken per process.
    by_port: dict[tuple[str, int], set[str]] = {}
    by_address: dict[tuple[str, str], set[int]] = {}
    for conn in connections:
        remote_ip = str(conn.get("remote_ip") or "")
        remote_port = int(_num(conn.get("remote_port")))
        process = str(conn.get("process") or "bilinmiyor")
        if not remote_port or not _is_external(remote_ip):
            continue
        by_address.setdefault((process, remote_ip), set()).add(remote_port)
        if _is_internal(remote_ip):
            by_port.setdefault((process, remote_port), set()).add(remote_ip)
        shell = process.lower().removesuffix(".exe")
        if shell in SHELL_PROCESSES:
            key = f"net.shell:{process.lower()}"
            findings[key] = Finding(
                key, "network", "high", f"Komut yorumlayıcısından ağ bağlantısı: {process}",
                f"{process} süreci {remote_ip}:{remote_port} adresine doğrudan bağlı. Komut yorumlayıcılarının kendi ağ "
                "bağlantısı kurması ters kabuk (reverse shell) belirtisi olabilir.",
                {"remote_ip": remote_ip, "remote_port": remote_port, "process": process, "pid": conn.get("pid")},
            )
    for (process, remote_port), addresses in by_port.items():
        if len(addresses) >= int(t["scan_hosts"]):
            key = f"net.scan:{remote_port}:{process.lower()}"
            findings[key] = Finding(
                key, "network", "high", f"İç ağ taraması: port {remote_port}",
                f"{process} süreci iç ağdaki {len(addresses)} farklı bilgisayarın {remote_port} numaralı portuna bağlı. "
                "Bu davranış ağ keşfi veya yatay yayılma girişimi olabilir.",
                {"remote_port": remote_port, "hosts": len(addresses), "process": process, "threshold": t["scan_hosts"],
                 "sample": sorted(addresses)[:10]},
            )
    for (process, remote_ip), remote_ports in by_address.items():
        if len(remote_ports) >= int(t["sweep_ports"]):
            key = f"net.sweep:{remote_ip}:{process.lower()}"
            findings[key] = Finding(
                key, "network", "high", f"Port taraması: {remote_ip}",
                f"{process} süreci {remote_ip} adresinin {len(remote_ports)} farklı portuna bağlı. Tek bir hedefte çok "
                "sayıda portun denenmesi açık servis arayışını gösterir.",
                {"remote_ip": remote_ip, "ports": len(remote_ports), "process": process, "threshold": t["sweep_ports"],
                 "sample": sorted(remote_ports)[:20]},
            )

    risky = set(t["risky_listening_ports"])
    for sock in listening:
        port = int(_num(sock.get("port")))
        address = str(sock.get("ip") or "")
        if port in risky and not address.startswith("127.") and address != "::1":
            key = f"net.listen:{port}"
            findings[key] = Finding(
                key, "network", "medium", f"Riskli servis dinlemede: port {port}",
                f"{sock.get('process') or 'Bilinmeyen süreç'} {address}:{port} üzerinde dış bağlantı kabul ediyor.",
                {"port": port, "ip": address, "process": sock.get("process"), "pid": sock.get("pid")},
            )

    if len(connections) >= t["connection_count"]:
        findings["net.count"] = Finding(
            "net.count", "network", "medium", "Aşırı sayıda ağ bağlantısı",
            f"Aktif bağlantı sayısı {len(connections)}, eşik {t['connection_count']}.",
            {"value": len(connections), "threshold": t["connection_count"]},
        )
    return list(findings.values())


def security_findings(security: dict, t: dict) -> list[Finding]:
    findings: list[Finding] = []
    firewall = security.get("firewall") or {}
    antivirus = security.get("antivirus") or {}
    updates = security.get("updates") or {}

    if firewall.get("enabled") is False:
        disabled = [p.get("name") for p in firewall.get("profiles") or [] if p.get("enabled") is False]
        findings.append(Finding(
            "sec.firewall", "security", "high", "Güvenlik duvarı devre dışı",
            "Güvenlik duvarı kapalı" + (f" (profil: {', '.join(map(str, disabled))})." if disabled else "."),
            {"profiles": firewall.get("profiles")},
        ))
    if antivirus.get("enabled") is False:
        findings.append(Finding(
            "sec.antivirus", "security", "critical", "Antivirüs koruması devre dışı",
            f"{antivirus.get('name') or 'Antivirüs'} etkin değil.", {"antivirus": antivirus},
        ))
    elif antivirus.get("realtime") is False:
        findings.append(Finding(
            "sec.realtime", "security", "high", "Gerçek zamanlı koruma kapalı",
            f"{antivirus.get('name') or 'Antivirüs'} gerçek zamanlı koruması kapalı.", {"antivirus": antivirus},
        ))
    age = antivirus.get("definitions_age_days")
    if age is not None and _num(age) > t["definitions_age_days"]:
        findings.append(Finding(
            "sec.definitions", "security", "medium", "Antivirüs imzaları güncel değil",
            f"Virüs tanımları {int(_num(age))} gündür güncellenmemiş.", {"definitions_age_days": age},
        ))
    if security.get("uac_enabled") is False:
        findings.append(Finding(
            "sec.uac", "security", "high", "Kullanıcı Hesabı Denetimi kapalı",
            "Kullanıcı Hesabı Denetimi (UAC) devre dışı. Programlar onay istemeden yönetici yetkisiyle çalışabilir.",
            {"uac_enabled": False},
        ))
    for item in security.get("startup_items") or []:
        command = str(item.get("command") or "").lower().replace("\\\\", "\\")
        if any(marker in command for marker in TEMP_DIR_MARKERS):
            findings.append(Finding(
                f"sec.autorun:{item.get('name')}", "security", "high",
                f"Geçici dizinden çalışan başlangıç öğesi: {item.get('name')}",
                f"Sistem açılışında geçici bir dizindeki program çalıştırılıyor: {item.get('command')}",
                dict(item),
            ))
    days = updates.get("days_since")
    if days is not None and _num(days) > t["update_age_days"]:
        findings.append(Finding(
            "sec.updates", "security", "medium", "İşletim sistemi güncellemeleri gecikmiş",
            f"Son güncelleme {int(_num(days))} gün önce yüklenmiş.", {"days_since": days},
        ))
    return findings


def startup_findings(previous: dict | None, current: dict) -> list[Finding]:
    """New autostart entries compared to the previous audit."""
    if not previous or "startup_items" not in previous:
        return []

    def key(item: dict) -> tuple[str, str]:
        return (str(item.get("name")), str(item.get("command")))

    known = {key(item) for item in previous.get("startup_items") or []}
    findings = []
    for item in current.get("startup_items") or []:
        if key(item) not in known:
            findings.append(Finding(
                f"evt.startup:{item.get('name')}", "security", "medium",
                f"Yeni başlangıç öğesi: {item.get('name')}",
                f"Sistem açılışında çalışacak yeni bir öğe eklendi: {item.get('command') or item.get('location')}",
                dict(item),
            ))
    return findings


def event_finding(category: str, severity: str, message: str, details: dict | None) -> Finding | None:
    """Agent events that must be surfaced as alerts."""
    details = details or {}
    if category == "integrity":
        path = str(details.get("path", ""))
        return Finding(f"evt.integrity:{path}", "integrity", severity, "Dosya bütünlüğü ihlali", message, details)
    if category == "usb" and details.get("action") == "connected":
        device = str(details.get("device") or details.get("mount") or "")
        return Finding(f"evt.usb:{device}", "usb", "low", "Harici depolama aygıtı bağlandı", message, details)
    if category == "log":
        return log_finding(message, details)
    return None


def log_finding(message: str, details: dict) -> Finding | None:
    """Operating system log records that warrant an alert on their own."""
    kind = details.get("kind")
    if kind == "audit_cleared":
        return Finding(
            "evt.log.audit_cleared", "log", "critical", "Güvenlik denetim günlüğü temizlendi",
            "İşletim sisteminin güvenlik günlüğü temizlendi. Bu işlem izleri gizlemek amacıyla yapılmış olabilir.",
            details,
        )
    if kind == "audit_policy_changed":
        return Finding("evt.log.audit_policy", "log", "high", "Sistem denetim ilkesi değiştirildi", message, details)
    if kind == "service_installed":
        service = str(details.get("service") or "")
        return Finding(f"evt.log.service:{service}", "log", "medium", f"Yeni sistem servisi: {service}", message, details)
    if kind == "account_created":
        user = str(details.get("user") or "")
        return Finding(f"evt.log.account:{user}", "log", "medium", f"Yeni kullanıcı hesabı: {user}", message, details)
    if kind == "group_changed":
        group = str(details.get("group") or "")
        return Finding(
            f"evt.log.group:{group}:{details.get('member') or ''}", "log", "high",
            f"Güvenlik grubuna üye eklendi: {group}", message, details,
        )
    if kind == "account_deleted":
        user = str(details.get("user") or "")
        return Finding(
            f"evt.log.account_deleted:{user}", "log", "medium", f"Kullanıcı hesabı silindi: {user}", message, details,
        )
    if kind == "account_locked":
        user = str(details.get("user") or "")
        return Finding(f"evt.log.lockout:{user}", "log", "medium", f"Kullanıcı hesabı kilitlendi: {user}", message, details)
    return None


def privilege_finding(message: str, details: dict, t: dict) -> Finding | None:
    """A command run with administrator rights that touches accounts, defences or the traces of either."""
    if details.get("kind") != "privilege_use":
        return None
    command = str(details.get("command") or "")
    lowered = command.lower()
    match = next((entry for entry in t["sensitive_commands"] if entry and entry in lowered), None)
    if match is None:
        return None
    user = str(details.get("user") or "")
    return Finding(
        f"evt.log.privilege:{user}", "log", "medium", f"Yönetici yetkisiyle hassas komut: {user}",
        f"{user} kullanıcısı yönetici yetkisiyle izleme listesindeki '{match}' ifadesini içeren bir komut çalıştırdı: "
        f"{command}",
        {**details, "match": match},
    )


def integrity_burst_finding(changes: int, t: dict) -> Finding | None:
    """Many watched files changed within one report: more than an edit, possibly encryption or wiping."""
    if changes < int(t["integrity_burst"]):
        return None
    return Finding(
        "evt.integrity.mass", "integrity", "critical", "Toplu dosya değişikliği",
        f"Tek bir bildirimde izlenen {changes} dosya değişti, silindi veya eklendi. Fidye yazılımı veya toplu silme "
        "olasılığına karşı bilgisayarı inceleyin.",
        {"count": changes, "threshold": t["integrity_burst"]},
    )


# Failed sign-ins aimed at this many different accounts suggest one password tried against many users.
SPRAY_USERS = 5


def summarize_auth_failures(rows: list[tuple], now: Any, t: dict) -> dict[str, Any]:
    """Count the failed sign-ins of one host in both evaluation windows.

    rows holds (time, user, source address) of the recent failures. The short window catches a
    burst; the long window catches attempts deliberately spread out to stay under the burst limit.
    """
    burst_since = now - timedelta(minutes=int(t["failed_login_window_minutes"]))
    slow_since = now - timedelta(minutes=int(t["failed_login_slow_window_minutes"]))
    recent = [row for row in rows if row[0] > slow_since]
    users = {row[1] for row in recent if row[1]}
    addresses: dict[str, int] = {}
    for row in recent:
        if row[2]:
            addresses[row[2]] = addresses.get(row[2], 0) + 1
    return {
        "burst": sum(1 for row in recent if row[0] > burst_since),
        "sustained": len(recent),
        "users": len(users),
        "address": max(addresses, key=lambda address: addresses[address]) if addresses else None,
    }


def auth_failure_finding(burst: int, latest: dict, t: dict, sustained: int = 0, users: int = 0) -> Finding | None:
    """Password guessing, recognized by a burst of failed sign-ins or by a slower, sustained series.

    burst and sustained are the failure counts of the short and the long window; both include the
    newest record. The two patterns share one rule key, so an attack keeps a single alert open.
    """
    if burst >= int(t["failed_logins"]):
        pattern, count = "burst", burst
        window, limit = int(t["failed_login_window_minutes"]), int(t["failed_logins"])
        description = f"Son {window} dakikada {count} başarısız oturum açma denemesi kaydedildi."
    elif sustained >= int(t["failed_logins_slow"]):
        pattern, count = "slow", sustained
        window, limit = int(t["failed_login_slow_window_minutes"]), int(t["failed_logins_slow"])
        description = (
            f"Son {window} dakikada {count} başarısız oturum açma denemesi kaydedildi. Denemeler kısa süreli "
            "eşiğin altında kalacak biçimde zamana yayılmış."
        )
    else:
        return None
    if users >= SPRAY_USERS:
        description += f" Denemeler {users} farklı kullanıcı hesabına yöneliyor."
    description += " Parola tahmin saldırısı olasılığına karşı kaynağı inceleyin."
    return Finding(
        "evt.auth.bruteforce", "log", "high", "Çok sayıda başarısız oturum açma denemesi", description,
        {
            "count": count, "window_minutes": window, "threshold": limit, "pattern": pattern,
            "users": users or None, "user": latest.get("user"), "address": latest.get("address"),
        },
    )


# Trend rules -------------------------------------------------------------------

TREND_MIN_MINUTES = 30
TREND_MIN_SAMPLES = 30
TREND_POINTS = 120


def linear_trend(points: list[tuple[float, float]]) -> tuple[float, float]:
    """Least squares line through (x, y) points. Returns the slope and the coefficient of determination."""
    count = len(points)
    if count < 2:
        return 0.0, 0.0
    mean_x = sum(x for x, _ in points) / count
    mean_y = sum(y for _, y in points) / count
    spread_x = sum((x - mean_x) ** 2 for x, _ in points)
    spread_y = sum((y - mean_y) ** 2 for _, y in points)
    if spread_x == 0 or spread_y == 0:
        return 0.0, 0.0
    covariance = sum((x - mean_x) * (y - mean_y) for x, y in points)
    return covariance / spread_x, covariance * covariance / (spread_x * spread_y)


def trend_findings(metrics: dict, history: list[Any] | Series, now: Any, t: dict) -> list[Finding]:
    """Forecasts from the slope of the recent history: memory that keeps growing and a disk that fills up.

    A z score compares a sample with the mean of the baseline; a slow, steady rise moves the baseline
    along with it and is seen late. A fitted line sees the direction instead of the level. The fit must
    explain most of the variance (R squared) so that noise around a flat level never yields a forecast.
    history is ordered newest first; items without a time stamp are ignored.
    """
    picked, available, oldest = as_series(history).timed(TREND_POINTS)
    if available < TREND_MIN_SAMPLES or oldest is None:
        return []
    span = (now - oldest).total_seconds() / 60
    if span < TREND_MIN_MINUTES:
        return []
    minimum_fit = float(t["trend_min_r2"])
    findings: list[Finding] = []

    def forecast(attr: str, current: float, ceiling: float, minimum_rise: float) -> tuple[float, float, float] | None:
        """(minutes until the ceiling, slope per hour, R squared) when the series is rising towards it."""
        if current >= ceiling or any(getattr(row, attr) == -1 for row in picked):
            return None
        points = [(-(now - sample.ts).total_seconds() / 60, float(getattr(sample, attr))) for sample in picked]
        points.append((0.0, current))
        slope, fit = linear_trend(points)
        if slope <= 0 or fit < minimum_fit or slope * span < minimum_rise:
            return None
        return (ceiling - current) / slope, slope * 60, fit

    mem = _num(metrics.get("mem_percent"))
    result = forecast("mem", mem, float(t["memory_percent"]), 5.0)
    if result and result[0] <= float(t["trend_horizon_minutes"]):
        minutes, rate, fit = result
        findings.append(Finding(
            "trend.memory", "performance", "medium", "Bellek kullanımı düzenli olarak artıyor",
            f"Bellek kullanımı saatte {rate:.1f} puan artıyor (güncel %{mem:.0f}). Bu hızla yaklaşık {minutes:.0f} dakika "
            f"içinde %{t['memory_percent']} eşiğine ulaşacak. Bellek sızıntısı olasılığına karşı süreçleri inceleyin.",
            {"value": mem, "rate_per_hour": round(rate, 2), "minutes_left": round(minutes), "fit": round(fit, 2),
             "threshold": t["memory_percent"]},
        ))

    disks = [_num(disk.get("percent")) for disk in metrics.get("disks") or []]
    if disks:
        disk = max(disks)
        result = forecast("disk", disk, 100.0, 1.0)
        if result and result[0] <= float(t["disk_forecast_hours"]) * 60:
            minutes, rate, fit = result
            findings.append(Finding(
                "trend.disk", "performance", "high" if minutes <= 120 else "medium", "Disk hızla doluyor",
                f"En dolu birimin doluluk oranı saatte {rate:.1f} puan artıyor (güncel %{disk:.0f}). Bu hızla yaklaşık "
                f"{minutes / 60:.1f} saat içinde tamamen dolacak.",
                {"value": disk, "rate_per_hour": round(rate, 2), "minutes_left": round(minutes), "fit": round(fit, 2)},
            ))
    return findings


# Ports at and above this number are handed out by the operating system for outgoing connections.
EPHEMERAL_PORT_START = 32768


def new_listener_findings(previous: list[dict] | None, current: list[dict]) -> list[Finding]:
    """Ports that started accepting external connections since the previous report of the host."""
    if previous is None:
        return []

    def external(sock: dict) -> int | None:
        port = int(_num(sock.get("port")))
        address = str(sock.get("ip") or "")
        if not 0 < port < EPHEMERAL_PORT_START or address.startswith("127.") or address == "::1":
            return None
        return port

    known = {external(sock) for sock in previous}
    findings: dict[int, Finding] = {}
    for sock in current:
        port = external(sock)
        if port is None or port in known:
            continue
        process = sock.get("process") or "bilinmeyen süreç"
        findings[port] = Finding(
            f"evt.listen.new:{port}", "network", "medium", f"Yeni dinleme portu: {port}",
            f"{process} süreci {sock.get('ip')}:{port} üzerinde bağlantı kabul etmeye başladı. Bu port bir önceki "
            "bildirimde açık değildi.",
            {"port": port, "ip": sock.get("ip"), "process": sock.get("process"), "pid": sock.get("pid")},
        )
    return list(findings.values())


def clock_finding(sent_at: Any, received_at: Any, t: dict) -> Finding | None:
    """A host whose clock disagrees with the server. Its event times cannot be trusted or correlated."""
    skew = (sent_at - received_at).total_seconds()
    if abs(skew) < float(t["clock_skew_seconds"]):
        return None
    direction = "ileride" if skew > 0 else "geride"
    return Finding(
        "agent.clock", "agent", "medium", "Bilgisayarın saati sunucuyla uyuşmuyor",
        f"Bilgisayarın saati sunucu saatinden {abs(skew):.0f} saniye {direction}. Olay kayıtlarının zamanı hatalı "
        "olabilir; zaman eşitleme ayarını denetleyin.",
        {"skew_seconds": round(skew), "threshold": t["clock_skew_seconds"]},
    )


def distributed_auth_finding(address: str, hosts: int, attempts: int, t: dict) -> Finding | None:
    """One source address failing to sign in on several hosts: a guessing attack spread across the fleet.

    Each host may see too few attempts to cross its own limits; only the count across hosts reveals it.
    """
    if not address or hosts < int(t["distributed_login_hosts"]) or attempts < int(t["distributed_login_attempts"]):
        return None
    window = int(t["failed_login_slow_window_minutes"])
    return Finding(
        f"evt.auth.distributed:{address}", "log", "critical", "Dağıtık parola tahmin saldırısı",
        f"{address} adresinden son {window} dakikada {hosts} farklı bilgisayarda toplam {attempts} başarısız oturum "
        "açma denemesi kaydedildi. Denemeler bilgisayar başına eşiğin altında kalacak biçimde dağıtılmış olabilir.",
        {"address": address, "hosts": hosts, "count": attempts, "window_minutes": window},
    )


def targeted_account_finding(account: str, hosts: int, attempts: int, addresses: int, t: dict) -> Finding | None:
    """One account failing to sign in on several hosts, whatever address the attempts come from."""
    if not account or hosts < int(t["distributed_login_hosts"]) or attempts < int(t["distributed_login_attempts"]):
        return None
    window = int(t["failed_login_slow_window_minutes"])
    return Finding(
        f"evt.auth.targeted:{account.lower()}", "log", "high", f"Hesap birçok bilgisayarda deneniyor: {account}",
        f"{account} hesabıyla son {window} dakikada {hosts} farklı bilgisayarda toplam {attempts} başarısız oturum açma denemesi "
        f"kaydedildi. Denemeler {addresses} farklı adresten geldi; saldırgan adres değiştiriyor olabilir.",
        {"user": account, "hosts": hosts, "count": attempts, "addresses": addresses, "window_minutes": window},
    )


# Sign-ins ----------------------------------------------------------------------

# At most this many newly opened sessions of one report are evaluated.
MAX_OPENED_SESSIONS = 20


def account_name(user: Any) -> str:
    """The account without its domain, in lower case: CORP\\ayse, ayse@corp.local and Ayse are one user."""
    return str(user or "").strip().rsplit("\\", 1)[-1].split("@", 1)[0].casefold()


def success_after_failures(opened: list[dict], rows: list[tuple], t: dict) -> list[Finding]:
    """Sign-ins that follow a series of failed attempts for the same account or from the same address.

    rows holds (time, user, source address) of the recent failures of the host.
    """
    findings: dict[str, Finding] = {}
    window = int(t["failed_login_slow_window_minutes"])
    for session in opened[:MAX_OPENED_SESSIONS]:
        user = account_name(session.get("user"))
        origin = str(session.get("origin") or "") if ops.is_remote(session) else ""
        failures = sum(1 for _, name, address in rows if (user and account_name(name) == user) or (origin and address == origin))
        if failures < int(t["success_after_failures"]):
            continue
        source = f" {origin} adresinden" if origin else ""
        findings.setdefault(user, Finding(
            f"evt.auth.success:{user}", "log", "critical", "Başarısız denemelerin ardından oturum açıldı",
            f"{session.get('user')} hesabıyla{source} oturum açıldı. Bu hesap veya adres için son {window} dakikada "
            f"{failures} başarısız deneme kaydedilmişti; parola tahmin edilmiş olabilir.",
            {"user": session.get("user"), "origin": origin or None, "failures": failures, "window_minutes": window},
        ))
    return list(findings.values())


def new_origin_findings(opened: list[dict], known: set[tuple[str, str]], oldest: Any, now: Any, t: dict) -> list[Finding]:
    """Remote sign-ins of a user from a source the host has not seen that user come from before.

    known holds the (user, origin) pairs of the earlier session events of the host and oldest the time
    of its first one. While the host is still learning which sources are usual, nothing is reported.
    """
    if oldest is None or oldest > now - timedelta(hours=int(t["session_learning_hours"])):
        return []
    findings: dict[str, Finding] = {}
    for session in opened[:MAX_OPENED_SESSIONS]:
        user, origin = str(session.get("user") or ""), str(session.get("origin") or "")
        if not ops.is_remote(session) or (user, origin) in known:
            continue
        key = f"evt.session.origin:{user}@{origin}"
        findings.setdefault(key, Finding(
            key, "session", "medium", "Yeni kaynaktan uzak oturum",
            f"{user} kullanıcısı bu bilgisayarda ilk kez {origin} kaynağından uzak oturum açtı.",
            {"user": user, "origin": origin},
        ))
    return list(findings.values())


def session_spread_findings(host_name: str, sessions: list[dict], others: list[tuple[str, Any]], t: dict) -> list[Finding]:
    """Accounts of this host that hold remote sessions on several hosts at the same time.

    others holds (host name, sessions) of the other hosts that are reporting.
    """
    current = {account_name(s.get("user")): str(s.get("user")) for s in sessions if ops.is_remote(s)}
    current.pop("", None)
    spread: dict[str, list[str]] = {user: [] for user in current}
    for name, payload in others:
        for user in {account_name(s.get("user")) for s in sanitize.records(payload) if ops.is_remote(s)} & spread.keys():
            spread[user].append(name)
    findings = []
    for user, names in sorted(spread.items()):
        count = len(names) + 1
        if count < int(t["session_spread_hosts"]):
            continue
        listed = [host_name, *sorted(names, key=str.lower)][:20]
        findings.append(Finding(
            f"corr.session.spread:{user}", "session", "high", "Aynı hesap birçok bilgisayarda uzaktan oturum açtı",
            f"{current[user]} hesabının aynı anda {count} bilgisayarda uzak oturumu var: {', '.join(listed)}. "
            "Ele geçirilmiş bir hesapla bilgisayarlar arasında geçiş yapılıyor olabilir.",
            {"user": current[user], "hosts": count, "names": listed},
        ))
    return findings


async def load_session_origins(
    db: AsyncSession, host_id: str, opened: list[dict], before: Any
) -> tuple[Any, set[tuple[str, str]]]:
    """(time of the first session event of the host, the (user, origin) pairs of its earlier ones).

    Only the origins of the opened sessions are looked up.
    """
    origins = {str(s.get("origin")) for s in opened[:MAX_OPENED_SESSIONS] if ops.is_remote(s)}
    if not origins:
        return None, set()
    mine = (Event.host_id == host_id, Event.category == "session", Event.ts < before)
    oldest = await db.scalar(select(func.min(Event.ts)).where(*mine))
    rows = await db.execute(
        select(Event.details["user"].astext, Event.details["origin"].astext)
        .where(*mine, Event.details["origin"].astext.in_(origins)).distinct()
    )
    return oldest, {(user, origin) for user, origin in rows}


async def load_other_sessions(db: AsyncSession, host_id: str, online_since: Any) -> list[tuple[str, Any]]:
    """(host name, sessions) of the other hosts that are reporting and have someone signed in."""
    rows = await db.execute(
        select(func.coalesce(func.nullif(Host.display_name, ""), Host.hostname), Snapshot.payload)
        .join(Host, Host.id == Snapshot.host_id)
        .where(Snapshot.kind == "sessions", Snapshot.host_id != host_id, Host.last_seen >= online_since,
               Snapshot.payload != [])
    )
    return [(name, payload) for name, payload in rows]


# Baseline deviations --------------------------------------------------------------

# At most this many alerts per kind; a host that differs in more is not described better by more alerts.
MAX_DRIFT_FINDINGS = 20


def drift_findings(baseline: dict | None, listening: list[dict] | None, security: dict | None) -> list[Finding]:
    """Listening ports and autostart entries the accepted baseline of the host does not hold.

    Programs are left out: an agent sends only the leading processes, so a program that is new to the
    list may have been running all along.
    """
    if baseline is None:
        return []
    result = ops.drift(baseline, None, {"listening": listening} if listening else None, security or None)
    ports: dict[str, Finding] = {}
    for sock in result["listening_added"]:
        key = f"drift.listening:{sock['protocol']}/{sock['port']}"
        ports.setdefault(key, Finding(
            key, "network", "medium", "Temel durumda olmayan dinleme portu",
            f"{sock['process'] or 'Bilinmeyen süreç'} {sock['ip'] or '*'}:{sock['port']} ({sock['protocol']}) portunu dinliyor. "
            "Bu port, bilgisayarın kaydedilen temel durumunda yok.",
            dict(sock),
        ))
    entries: dict[str, Finding] = {}
    for item in result["startup_added"]:
        key = f"drift.startup:{item['name']}"
        entries.setdefault(key, Finding(
            key, "security", "medium", "Temel durumda olmayan başlangıç öğesi",
            f"Sistem açılışında çalışan {item['name'] or 'adsız'} öğesi bilgisayarın kaydedilen temel durumunda yok: "
            f"{item['command'] or item['location']}",
            dict(item),
        ))
    return [*list(ports.values())[:MAX_DRIFT_FINDINGS], *list(entries.values())[:MAX_DRIFT_FINDINGS]]


async def load_address_failures(db: AsyncSession, address: str, minutes: int) -> tuple[int, int]:
    """(distinct hosts, attempts) of the failed sign-ins that came from one source address."""
    since = utcnow() - timedelta(minutes=minutes)
    row = (await db.execute(
        select(func.count(func.distinct(Event.host_id)), func.count())
        .where(
            Event.category == "log", Event.ts >= since,
            Event.details["kind"].astext == "auth_failure", Event.details["address"].astext == address,
        )
    )).one()
    return int(row[0]), int(row[1])


async def load_account_failures(db: AsyncSession, account: str, minutes: int) -> tuple[int, int, int]:
    """(distinct hosts, attempts, distinct addresses) of the failed sign-ins with one account."""
    row = (await db.execute(
        select(func.count(func.distinct(Event.host_id)), func.count(), func.count(func.distinct(Event.details["address"].astext)))
        .where(
            Event.category == "log", Event.ts >= utcnow() - timedelta(minutes=minutes),
            Event.details["kind"].astext == "auth_failure", func.lower(Event.details["user"].astext) == account.lower(),
        )
    )).one()
    return int(row[0]), int(row[1]), int(row[2])


async def load_auth_failures(db: AsyncSession, host_id: str, minutes: int, limit: int = 5000) -> list[tuple]:
    """(time, user, source address) of the failed sign-ins a host reported in the last minutes."""
    since = utcnow() - timedelta(minutes=minutes)
    rows = await db.execute(
        select(Event.ts, Event.details["user"].astext, Event.details["address"].astext)
        .where(
            Event.host_id == host_id, Event.category == "log", Event.ts >= since,
            Event.details["kind"].astext == "auth_failure",
        )
        .order_by(Event.ts.desc())
        .limit(limit)
    )
    return [tuple(row) for row in rows]


def risk_score(severities: Any) -> int:
    """Risk of a host: the capped sum of the weights of its active alerts."""
    return min(100, sum(SEVERITY_WEIGHT.get(severity, 0) for severity in severities))


async def apply_findings(
    db: AsyncSession, host: Host, findings: list[Finding], evaluated_prefixes: list[str],
    chain_thresholds: dict | None = None,
) -> tuple[list[Alert], list[Event]]:
    """Create or refresh alerts, close cleared ones, and recompute the host risk score.

    With chain_thresholds the attack chain rule is evaluated too. It reads the alerts that are active
    once the findings have been applied, so it costs no query of its own.
    Returns the alerts that were newly opened and the events written for them.
    """
    now = utcnow()
    active = list(await db.scalars(
        select(Alert).where(Alert.host_id == host.id, Alert.status.in_(("open", "acknowledged")))
    ))
    by_key = {alert.rule_key: alert for alert in active}
    created: list[Alert] = []
    events: list[Event] = []
    seen: set[str] = set()

    def upsert(finding: Finding) -> None:
        # Keys and titles embed paths and names reported by agents; keep them within the column size.
        finding.rule_key = finding.rule_key[:255]
        finding.title = finding.title[:255]
        seen.add(finding.rule_key)
        alert = by_key.get(finding.rule_key)
        if alert:
            alert.last_seen = now
            alert.description = finding.description
            alert.details = finding.details
            if finding.rule_key.startswith("evt."):
                alert.count += 1
            if SEVERITY_WEIGHT[finding.severity] > SEVERITY_WEIGHT.get(alert.severity, 0):
                alert.severity = finding.severity
            return
        alert = Alert(
            host_id=host.id, rule_key=finding.rule_key, category=finding.category, severity=finding.severity,
            title=finding.title, description=finding.description, details=finding.details,
            status="open", count=1, first_seen=now, last_seen=now,
        )
        db.add(alert)
        by_key[finding.rule_key] = alert
        active.append(alert)
        created.append(alert)
        event = Event(
            host_id=host.id, ts=now, category="alert", severity=finding.severity,
            message=f"Uyarı oluşturuldu: {finding.title}",
            details={"rule": finding.rule_key, "category": finding.category, **finding.details},
        )
        db.add(event)
        events.append(event)

    def close_cleared(prefixes: list[str]) -> None:
        for alert in active:
            if alert.rule_key in seen or alert.status == "resolved":
                continue
            if any(alert.rule_key.startswith(prefix) for prefix in prefixes):
                close(alert)

    def close(alert: Alert) -> None:
        alert.status = "resolved"
        alert.resolved_at = now
        alert.resolved_by = "sistem"
        event = Event(
            host_id=host.id, ts=now, category="alert", severity="info",
            message=f"Uyarı kendiliğinden kapandı: {alert.title}", details={"rule": alert.rule_key},
        )
        db.add(event)
        events.append(event)

    for finding in findings:
        upsert(finding)
    close_cleared(evaluated_prefixes)
    if chain_thresholds is not None:
        chain = chain_finding([(a.rule_key, a.severity) for a in active if a.status != "resolved"], chain_thresholds)
        if chain:
            upsert(chain)
        close_cleared(["corr.chain"])

    host.risk_score = risk_score(a.severity for a in active if a.status != "resolved")
    return created, events


async def resolve_rule(db: AsyncSession, host_id: str, rule_key: str) -> None:
    await db.execute(
        update(Alert)
        .where(Alert.host_id == host_id, Alert.rule_key == rule_key, Alert.status != "resolved")
        .values(status="resolved", resolved_at=utcnow(), resolved_by="sistem")
    )
