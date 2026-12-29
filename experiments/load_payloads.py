"""Request bodies for the ingest load test (benchmark_ingest.py).

A load test needs many agents reporting at once, which one machine cannot provide. This module builds
reports in the exact shape the real agent sends, so that the server does the same work per request.
They are sent only to the throwaway database the benchmark creates and drops; nothing here is ever
shown in the panel or stored in a production database.
"""

import hashlib
import json
import math
import random
import time
import urllib.request
from datetime import datetime, timedelta, timezone

DEPARTMENTS = ["MUH", "IK", "FIN", "ARGE", "DST", "YON", "LAB", "SAT"]
WINDOWS_VERSIONS = ["11 Pro (10.0.26100)", "11 Enterprise (10.0.22631)", "10 Pro (10.0.19045)"]
CPUS = ["Intel(R) Core(TM) i5-12500", "Intel(R) Core(TM) i7-13700", "AMD Ryzen 5 5600G", "AMD Ryzen 7 7700"]
PROCESSES = [
    ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    ("msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ("OUTLOOK.EXE", r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"),
    ("EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"),
    ("Teams.exe", r"C:\Program Files\WindowsApps\MSTeams\ms-teams.exe"),
    ("explorer.exe", r"C:\Windows\explorer.exe"),
    ("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
    ("svchost.exe", r"C:\Windows\System32\svchost.exe"),
    ("Code.exe", r"C:\Program Files\Microsoft VS Code\Code.exe"),
    ("sqlservr.exe", r"C:\Program Files\Microsoft SQL Server\MSSQL16\MSSQL\Binn\sqlservr.exe"),
    ("SearchIndexer.exe", r"C:\Windows\System32\SearchIndexer.exe"),
    ("dwm.exe", r"C:\Windows\System32\dwm.exe"),
]
REMOTES = ["13.107.42.14", "142.250.187.110", "52.97.201.34", "20.190.159.2", "104.18.32.47", "151.101.1.69"]


def post(server: str, path: str, body: dict, token: str | None = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(server + path, json.dumps(body).encode(), headers, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read())


class LoadHost:
    def __init__(self, index: int, server: str, key: str, enroll: bool = True) -> None:
        self.rng = random.Random(index)
        self.server = server
        self.index = index
        self.name = f"{DEPARTMENTS[index % len(DEPARTMENTS)]}-PC-{index + 1:03d}"
        self.cores = self.rng.choice([6, 8, 12, 16])
        self.memory = self.rng.choice([8, 16, 16, 32]) * 1024**3
        self.base_cpu = self.rng.uniform(8, 35)
        self.base_mem = self.rng.uniform(38, 72)
        self.disk = self.rng.uniform(35, 88)
        self.phase = self.rng.uniform(0, math.tau)
        self.tick = 0
        # Every fifth host carries a problem so the dashboard has something to show.
        self.firewall_off = index % 5 == 2
        self.suspicious = index % 5 == 4
        self.stale_updates = index % 4 == 3
        self.brute_forced = index % 5 == 1
        self.system = {
            "hostname": self.name,
            "os_name": "Windows",
            "os_version": self.rng.choice(WINDOWS_VERSIONS),
            "arch": "AMD64",
            "ip_address": f"10.20.{10 + index // 250}.{20 + index % 230}",
            "cpu_model": self.rng.choice(CPUS),
            "cpu_cores": self.cores,
            "memory_total": self.memory,
            "agent_version": "1.0.0",
        }
        self.machine_id = hashlib.sha256(f"simulated-{self.name}".encode()).hexdigest()[:40]
        # The load benchmark builds payloads with this class but registers its hosts itself.
        self.token = post(server, "/api/agent/enroll", {
            "enrollment_key": key, "machine_id": self.machine_id, "system": self.system,
        })["token"] if enroll else None

    def metrics(self) -> dict:
        wave = math.sin(self.tick / 40 + self.phase) * 10
        cpu = max(1.0, min(100.0, self.base_cpu + wave + self.rng.gauss(0, 4)))
        spike = self.suspicious and self.tick % 90 > 70
        if spike:
            cpu = min(100.0, cpu + 55)
        mem = max(5.0, min(99.0, self.base_mem + wave / 3 + self.rng.gauss(0, 1)))
        return {
            "cpu_percent": round(cpu, 1),
            "cpu_per_core": [round(max(0, min(100, cpu + self.rng.gauss(0, 12))), 1) for _ in range(self.cores)],
            "cpu_freq_mhz": 3200,
            "mem_total": self.memory,
            "mem_used": int(self.memory * mem / 100),
            "mem_percent": round(mem, 1),
            "swap_total": 4 * 1024**3,
            "swap_percent": round(max(0, mem - 45), 1),
            "disks": [
                {"mount": "C:\\", "device": "C:", "fstype": "NTFS", "total": 512 * 1000**3,
                 "used": int(512 * 1000**3 * self.disk / 100), "percent": round(self.disk, 1)},
                {"mount": "D:\\", "device": "D:", "fstype": "NTFS", "total": 1000**4,
                 "used": int(1000**4 * 0.41), "percent": 41.0},
            ],
            "disk_read_rate": abs(self.rng.gauss(2e6, 1.5e6)),
            "disk_write_rate": abs(self.rng.gauss(1e6, 8e5)),
            "net_sent_rate": abs(self.rng.gauss(9e4, 6e4)) + (6e6 if spike else 0),
            "net_recv_rate": abs(self.rng.gauss(6e5, 4e5)),
            "uptime_seconds": 86400 * (1 + self.index % 9) + self.tick * 5,
            "temperature_c": round(42 + cpu * 0.35 + self.rng.gauss(0, 1), 1),
            "gpu": {"name": "Intel(R) UHD Graphics 770", "util_percent": None, "mem_percent": None, "temperature_c": None},
            "process_count": 140 + self.index % 60 + int(self.rng.gauss(0, 3)),
            "connection_count": 40 + self.index % 30 + int(self.rng.gauss(0, 4)),
        }

    def processes(self) -> list[dict]:
        rows = []
        for pid, (name, exe) in enumerate(PROCESSES, start=1200 + self.index):
            rows.append({
                "pid": pid * 4, "ppid": 4, "name": name, "user": f"KURUM\\{self.name.lower()}", "exe": exe,
                "status": "running", "threads": self.rng.randint(4, 80),
                "started": time.time() - self.rng.randint(600, 80000),
                "cpu": round(abs(self.rng.gauss(2, 3)), 1), "mem": round(abs(self.rng.gauss(2.5, 2)), 1),
                "mem_bytes": int(abs(self.rng.gauss(3e8, 2e8))),
            })
        if self.suspicious:
            rows.append({
                "pid": 6660, "ppid": 1, "name": "xmrig.exe", "user": f"KURUM\\{self.name.lower()}",
                "exe": r"C:\Users\Public\AppData\Local\Temp\xmrig.exe", "status": "running", "threads": 12,
                "started": time.time() - 900, "cpu": 48.5, "mem": 1.2, "mem_bytes": 190_000_000,
            })
        return rows

    def connections(self) -> tuple[list[dict], list[dict]]:
        connections = [
            {"protocol": "TCP", "local_ip": self.system["ip_address"], "local_port": 49000 + i,
             "remote_ip": self.rng.choice(REMOTES), "remote_port": 443, "status": "ESTABLISHED",
             "pid": 4800 + i, "process": self.rng.choice(PROCESSES)[0]}
            for i in range(12)
        ]
        listening = [
            {"protocol": "TCP", "ip": "0.0.0.0", "port": 135, "pid": 980, "process": "svchost.exe"},
            {"protocol": "TCP", "ip": "0.0.0.0", "port": 445, "pid": 4, "process": "System"},
        ]
        if self.suspicious:
            connections.append({
                "protocol": "TCP", "local_ip": self.system["ip_address"], "local_port": 50112,
                "remote_ip": "185.220.101.44", "remote_port": 4444, "status": "ESTABLISHED",
                "pid": 6660, "process": "xmrig.exe",
            })
        if self.firewall_off:
            listening.append({"protocol": "TCP", "ip": "0.0.0.0", "port": 3389, "pid": 1120, "process": "svchost.exe"})
        return connections, listening

    def security(self) -> dict:
        days = 70 if self.stale_updates else 6 + self.index % 12
        last = datetime.now(timezone.utc) - timedelta(days=days)
        return {
            "firewall": {
                "enabled": not self.firewall_off,
                "profiles": [
                    {"name": "Domain", "enabled": True},
                    {"name": "Private", "enabled": True},
                    {"name": "Public", "enabled": not self.firewall_off},
                ],
            },
            "antivirus": {"name": "Microsoft Defender", "enabled": True, "realtime": True,
                          "definitions_age_days": 12 if self.stale_updates else 0, "version": "4.18.24090.11"},
            "updates": {
                "last_installed": last.isoformat(), "days_since": days,
                "recent": [{"id": f"KB50{44000 + self.index * 7 + i}", "description": "Security Update",
                            "installed_on": (last - timedelta(days=30 * i)).isoformat()} for i in range(4)],
            },
            "startup_items": [
                {"name": "SecurityHealth", "command": r"%windir%\system32\SecurityHealthSystray.exe",
                 "location": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "user": "Public"},
                {"name": "OneDrive", "command": r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background',
                 "location": r"HKU\...\Run", "user": self.name.lower()},
            ],
            "uac_enabled": True,
        }

    def log_events(self) -> list[dict]:
        """Windows Event Log records in the shape the real agent forwards them."""
        events = []
        # A remote address hammering the sign-in service for a few ticks at a time.
        if self.brute_forced and 20 <= self.tick % 150 < 26:
            for _ in range(self.rng.randint(2, 4)):
                user = self.rng.choice(["Administrator", "admin", "yedek", "misafir"])
                events.append({
                    "category": "log", "severity": "low",
                    "message": f"Başarısız oturum açma denemesi: {user} (203.0.113.57)",
                    "details": {"source": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                                "event_id": 4625, "level": "audit", "kind": "auth_failure", "user": user,
                                "address": "203.0.113.57", "logon_type": "10"},
                })
        if self.suspicious and self.tick == 12:
            events.append({
                "category": "log", "severity": "medium", "message": "Yeni sistem servisi kuruldu: WinRing0_1_2_0",
                "details": {"source": "System", "provider": "Service Control Manager", "event_id": 7045,
                            "level": "information", "kind": "service_installed", "service": "WinRing0_1_2_0",
                            "path": r"C:\Users\Public\AppData\Local\Temp\WinRing0x64.sys"},
            })
        if self.tick and self.rng.random() < 0.01:
            provider, event_id, text = self.rng.choice([
                ("Service Control Manager", 7031, "Windows Search hizmeti beklenmedik biçimde sonlandırıldı."),
                ("Application Error", 1000, "Hatalı uygulama adı: OUTLOOK.EXE, hatalı modül adı: mso20win32client.dll"),
                ("Disk", 51, "Disk belleği işlemi sırasında \\Device\\Harddisk1\\DR1 aygıtında bir hata algılandı."),
                ("DistributedCOM", 10016, "Uygulamaya özgü izin ayarları Yerel Etkinleştirme izni vermiyor."),
            ])
            events.append({
                "category": "log", "severity": "low", "message": text,
                "details": {"source": "System" if event_id != 1000 else "Application", "provider": provider,
                            "event_id": event_id, "level": "error"},
            })
        return events

    def step(self) -> None:
        payload: dict = {"metrics": self.metrics(), "events": []}
        if self.tick == 0:
            payload["system"] = self.system
        if self.tick % 3 == 0:
            payload["processes"] = self.processes()
            payload["connections"], payload["listening"] = self.connections()
        if self.tick % 60 == 0:
            payload["security"] = self.security()
        if self.tick and self.rng.random() < 0.004:
            payload["events"].append({
                "category": "usb", "severity": "low",
                "message": "Harici depolama aygıtı bağlandı: SanDisk Ultra USB Device",
                "details": {"action": "connected", "device": "SanDisk Ultra USB Device",
                            "serial": f"4C53{self.rng.randint(10**8, 10**9)}", "size": 62_000_000_000, "mount": "E:\\"},
            })
        if self.tick and self.rng.random() < 0.002:
            path = r"C:\Windows\System32\drivers\etc\hosts"
            payload["events"].append({
                "category": "integrity", "severity": "high", "message": f"İzlenen dosya değiştirildi: {path}",
                "details": {"path": path, "action": "modified",
                            "old_sha256": hashlib.sha256(b"old").hexdigest(),
                            "new_sha256": hashlib.sha256(str(self.tick).encode()).hexdigest()},
            })
        payload["events"] += self.log_events()
        post(self.server, "/api/agent/ingest", payload, self.token)
        self.tick += 1
