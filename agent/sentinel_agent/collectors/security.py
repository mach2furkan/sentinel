"""Security posture audit: firewall, antivirus, operating system updates, autostart entries.

Every field is None when the platform does not expose it, so the server can
tell "disabled" apart from "unknown".
"""

import plistlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..platform_utils import IS_LINUX, IS_MACOS, IS_WINDOWS, as_list, powershell_json, run


def _days_since(moment: datetime | None) -> int | None:
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - moment).days)


def _parse_cim_date(value) -> datetime | None:
    """PowerShell 5 serializes dates as /Date(ms)/, PowerShell 7 as ISO 8601."""
    if not value:
        return None
    if isinstance(value, dict):
        value = value.get("DateTime") or value.get("value")
    text = str(value)
    if text.startswith("/Date("):
        try:
            return datetime.fromtimestamp(int(text[6:].split(")")[0].split("+")[0].split("-")[0]) / 1000, timezone.utc)
        except ValueError:
            return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _windows() -> dict:
    profiles = [
        {"name": p.get("Name"), "enabled": bool(p.get("Enabled"))}
        for p in as_list(powershell_json("Get-NetFirewallProfile | Select-Object Name, Enabled"))
    ]
    firewall = {"enabled": all(p["enabled"] for p in profiles) if profiles else None, "profiles": profiles}

    antivirus: dict[str, Any] = {"name": None, "enabled": None, "realtime": None, "definitions_age_days": None}
    defender = powershell_json(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, "
        "AntivirusSignatureAge, AMProductVersion"
    )
    if isinstance(defender, dict):
        antivirus = {
            "name": "Microsoft Defender",
            "enabled": bool(defender.get("AntivirusEnabled")),
            "realtime": bool(defender.get("RealTimeProtectionEnabled")),
            "definitions_age_days": defender.get("AntivirusSignatureAge"),
            "version": defender.get("AMProductVersion"),
        }
    else:
        products = as_list(powershell_json(
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
            "| Select-Object displayName, productState"
        ))
        if products:
            product = products[0]
            state = int(product.get("productState") or 0)
            # Bits 12-13 of productState carry the real time protection status.
            antivirus.update({
                "name": product.get("displayName"),
                "enabled": bool(state & 0x1000),
                "realtime": bool(state & 0x1000),
            })

    hotfixes = as_list(powershell_json(
        "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn"
    ))
    recent = []
    for fix in hotfixes:
        installed = _parse_cim_date(fix.get("InstalledOn"))
        recent.append({
            "id": fix.get("HotFixID"),
            "description": fix.get("Description"),
            "installed_on": installed.isoformat() if installed else None,
        })
    dates = [datetime.fromisoformat(r["installed_on"]) for r in recent if r["installed_on"]]
    last = max(dates) if dates else None
    updates = {"last_installed": last.isoformat() if last else None, "days_since": _days_since(last), "recent": recent}

    startup = [
        {"name": s.get("Name"), "command": s.get("Command"), "location": s.get("Location"), "user": s.get("User")}
        for s in as_list(powershell_json(
            "Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User"
        ))
    ]

    uac = powershell_json(
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "| Select-Object EnableLUA"
    )
    return {
        "firewall": firewall,
        "antivirus": antivirus,
        "updates": updates,
        "startup_items": startup,
        "uac_enabled": bool(uac.get("EnableLUA")) if isinstance(uac, dict) else None,
    }


def _macos() -> dict:
    output = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    firewall_enabled = None
    if output:
        firewall_enabled = "enabled" in output.lower() and "disabled" not in output.lower()

    gatekeeper = run(["spctl", "--status"])
    antivirus = {
        "name": "XProtect / Gatekeeper",
        "enabled": ("assessments enabled" in gatekeeper) if gatekeeper else None,
        "realtime": None,
        "definitions_age_days": None,
    }

    updates: dict[str, Any] = {"last_installed": None, "days_since": None, "recent": []}
    try:
        with open("/Library/Receipts/InstallHistory.plist", "rb") as handle:
            history = plistlib.load(handle)
        history.sort(key=lambda item: item.get("date"), reverse=True)
        updates["recent"] = [
            {
                "id": item.get("displayVersion") or "",
                "description": item.get("displayName"),
                "installed_on": item["date"].replace(tzinfo=timezone.utc).isoformat() if item.get("date") else None,
            }
            for item in history[:8]
        ]
        if history and history[0].get("date"):
            last = history[0]["date"].replace(tzinfo=timezone.utc)
            updates.update({"last_installed": last.isoformat(), "days_since": _days_since(last)})
    except (OSError, plistlib.InvalidFileException, TypeError):
        pass

    startup = []
    for folder in (Path.home() / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
        if not folder.is_dir():
            continue
        for item in sorted(folder.glob("*.plist")):
            command = ""
            try:
                with item.open("rb") as handle:
                    data = plistlib.load(handle)
                arguments = data.get("ProgramArguments") or [data.get("Program", "")]
                command = " ".join(str(a) for a in arguments)
            except (OSError, plistlib.InvalidFileException, ValueError):
                pass
            startup.append({"name": item.stem, "command": command, "location": str(folder), "user": ""})

    return {
        "firewall": {"enabled": firewall_enabled, "profiles": []},
        "antivirus": antivirus,
        "updates": updates,
        "startup_items": startup,
        "uac_enabled": None,
    }


def _linux() -> dict:
    firewall_enabled = None
    output = run(["ufw", "status"])
    if output:
        firewall_enabled = "status: active" in output.lower()
    else:
        output = run(["firewall-cmd", "--state"])
        if output:
            firewall_enabled = output.strip() == "running"

    updates: dict[str, Any] = {"last_installed": None, "days_since": None, "recent": []}
    for path in ("/var/lib/dpkg/info", "/var/lib/rpm", "/var/lib/pacman/local"):
        try:
            last = datetime.fromtimestamp(Path(path).stat().st_mtime, timezone.utc)
        except OSError:
            continue
        updates.update({"last_installed": last.isoformat(), "days_since": _days_since(last)})
        break

    startup = []
    for folder in (Path("/etc/xdg/autostart"), Path.home() / ".config/autostart"):
        if not folder.is_dir():
            continue
        for item in sorted(folder.glob("*.desktop")):
            command = ""
            try:
                for line in item.read_text(errors="replace").splitlines():
                    if line.startswith("Exec="):
                        command = line[5:]
                        break
            except OSError:
                pass
            startup.append({"name": item.stem, "command": command, "location": str(folder), "user": ""})

    return {
        "firewall": {"enabled": firewall_enabled, "profiles": []},
        "antivirus": {"name": None, "enabled": None, "realtime": None, "definitions_age_days": None},
        "updates": updates,
        "startup_items": startup,
        "uac_enabled": None,
    }


def collect_security() -> dict:
    if IS_WINDOWS:
        return _windows()
    if IS_MACOS:
        return _macos()
    if IS_LINUX:
        return _linux()
    return {"firewall": {"enabled": None, "profiles": []}, "antivirus": {}, "updates": {}, "startup_items": []}
