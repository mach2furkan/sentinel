import hashlib
import platform
import socket
import uuid
from pathlib import Path

import psutil

from .. import __version__
from ..platform_utils import IS_LINUX, IS_MACOS, IS_WINDOWS, powershell_json, run


def machine_id() -> str:
    """A stable identifier that survives agent reinstalls."""
    raw = ""
    if IS_WINDOWS:
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:  # type: ignore[attr-defined]
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])  # type: ignore[attr-defined]
        except OSError:
            raw = ""
    elif IS_LINUX:
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = Path(path).read_text().strip()
                break
            except OSError:
                continue
    elif IS_MACOS:
        output = run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]) or ""
        for line in output.splitlines():
            if "IOPlatformUUID" in line:
                raw = line.split('"')[-2]
                break
    if not raw:
        raw = f"{socket.gethostname()}-{uuid.getnode()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


def primary_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # No packet is sent; connecting a UDP socket only selects the outgoing interface.
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return ""


def cpu_model() -> str:
    if IS_WINDOWS:
        info = powershell_json("Get-CimInstance Win32_Processor | Select-Object -First 1 Name")
        if isinstance(info, dict) and info.get("Name"):
            return str(info["Name"]).strip()
    elif IS_MACOS:
        output = run(["sysctl", "-n", "machdep.cpu.brand_string"])
        if output:
            return output.strip()
    elif IS_LINUX:
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or platform.machine()


def os_description() -> tuple[str, str]:
    if IS_WINDOWS:
        edition = platform.win32_edition() if hasattr(platform, "win32_edition") else ""
        return "Windows", f"{platform.release()} {edition} ({platform.version()})".replace("  ", " ")
    if IS_MACOS:
        return "macOS", platform.mac_ver()[0]
    try:
        release = platform.freedesktop_os_release()
        return "Linux", release.get("PRETTY_NAME", platform.release())
    except OSError:
        return platform.system(), platform.release()


def collect_system_info() -> dict:
    os_name, os_version = os_description()
    return {
        "hostname": socket.gethostname(),
        "os_name": os_name,
        "os_version": os_version,
        "arch": platform.machine(),
        "ip_address": primary_ip(),
        "cpu_model": cpu_model(),
        "cpu_cores": psutil.cpu_count(logical=True) or 0,
        "memory_total": psutil.virtual_memory().total,
        "agent_version": __version__,
    }


def collect_sessions() -> list[dict]:
    """The users signed in to this computer: name, terminal, where the sign-in came from and when it began."""
    sessions = []
    for entry in psutil.users():
        sessions.append({
            "user": entry.name or "",
            "terminal": entry.terminal or "",
            "origin": entry.host or "",
            "started": entry.started,
        })
    return sessions
