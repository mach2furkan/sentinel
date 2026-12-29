import argparse
import json
import logging
import signal
import sys
from pathlib import Path

from . import __version__, doctor
from .agent import Agent
from .config import ConfigError, load_config


def _utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def diagnose(agent: Agent, as_json: bool) -> int:
    """Self test of the collectors on this computer. Returns a process exit code."""
    _utf8_output()
    data = agent.collect_once()
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        system, metrics, security = data["system"], data["metrics"] or {}, data["security"] or {}
        firewall = (security.get("firewall") or {}).get("enabled")
        antivirus = security.get("antivirus") or {}
        state = {True: "açık", False: "kapalı", None: "belirlenemedi"}
        accounts = data["accounts"]
        accounts_text = "belirlenemedi" if accounts is None else f"{len(accounts)} hesap, {sum(a['admin'] for a in accounts)} yönetici"
        rows = [
            ("Bilgisayar", f"{system.get('hostname')} ({system.get('os_name')} {system.get('os_version')}, {system.get('arch')})"),
            ("İşlemci", f"%{metrics.get('cpu_percent')} ({system.get('cpu_cores')} çekirdek)"),
            ("Bellek", f"%{metrics.get('mem_percent')}"),
            ("Diskler", ", ".join(f"{d.get('mount')} %{d.get('percent')}" for d in metrics.get("disks") or []) or "yok"),
            ("Süreçler", f"{agent.processes.total} süreç, {len(data['processes'] or [])} tanesi listelendi"),
            ("Oturumlar", f"{len(data['sessions'] or [])} etkin oturum"),
            ("Ağ", f"{len(data['connections'] or [])} bağlantı, {len(data['listening'] or [])} dinleme noktası"),
            ("Güvenlik duvarı", state[firewall]),
            ("Antivirüs", f"{antivirus.get('name') or 'bulunamadı'} ({state[antivirus.get('enabled')]})"),
            ("Başlangıç öğeleri", str(len(security.get("startup_items") or []))),
            ("Yerel hesaplar", accounts_text),
            ("Yazılımlar", "belirlenemedi" if data["software"] is None else f"{len(data['software'])} program"),
            ("Harici depolama", f"{len(data['usb'] or [])} yeni aygıt olayı"),
            ("İşletim sistemi günlüğü", f"{len(data['logs'] or [])} kayıt"),
        ]
        width = max(len(label) for label, _ in rows)
        for label, value in rows:
            print(f"{label.ljust(width)}  {value}")
    for name, reason in data["errors"].items():
        print(f"HATA  {name} toplayıcısı: {reason}", file=sys.stderr)
    return 1 if data["errors"] or not data["metrics"] else 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description="Sentinel veri toplama ajanı")
    parser.add_argument("-c", "--config", type=Path, default=Path("agent.toml"), help="Yapılandırma dosyası (TOML)")
    parser.add_argument("--server", dest="server_url", help="Sunucu adresi, örnek: https://sentinel.kurum.local")
    parser.add_argument("--enrollment-key", help="Sunucudan alınan kayıt anahtarı")
    parser.add_argument("--data-dir", type=Path, help="Ajan durum dosyalarının tutulacağı dizin")
    parser.add_argument("--insecure", action="store_true", help="TLS sertifika doğrulamasını devre dışı bırakır")
    parser.add_argument("--once", action="store_true",
                        help="Toplayıcıları bir kez çalıştırır, özetini yazdırır ve çıkar; sunucuya veri göndermez")
    parser.add_argument("--doctor", action="store_true",
                        help="Sunucuya giden yolu adım adım denetler ve çıkar; kayıt yapmaz, veri göndermez")
    parser.add_argument("--json", action="store_true", help="--once ile birlikte: toplanan verinin tamamını JSON olarak yazdırır")
    parser.add_argument("-v", "--verbose", action="store_true", help="Ayrıntılı günlük çıktısı")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        config = load_config(args.config, {
            "server_url": args.server_url,
            "enrollment_key": args.enrollment_key,
            "data_dir": args.data_dir,
            "verify_tls": False if args.insecure else None,
        })
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc

    if args.doctor:
        _utf8_output()
        raise SystemExit(doctor.report(doctor.check(config)))
    if args.once:
        raise SystemExit(diagnose(Agent(config), args.json))

    agent = Agent(config)
    signal.signal(signal.SIGINT, lambda *_: agent.stop())
    signal.signal(signal.SIGTERM, lambda *_: agent.stop())
    agent.run()


if __name__ == "__main__":
    main()
