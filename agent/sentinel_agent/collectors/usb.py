from pathlib import Path

import psutil

from ..platform_utils import IS_LINUX, IS_MACOS, IS_WINDOWS, as_list, powershell_json


def _windows_devices() -> dict[str, dict]:
    devices: dict[str, dict] = {}
    drives = as_list(powershell_json(
        "Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } "
        "| Select-Object Model, SerialNumber, Size, PNPDeviceID",
        timeout=15,
    ))
    for drive in drives:
        key = str(drive.get("PNPDeviceID") or drive.get("SerialNumber") or drive.get("Model"))
        devices[key] = {
            "device": str(drive.get("Model") or "USB depolama aygıtı").strip(),
            "serial": str(drive.get("SerialNumber") or "").strip(),
            "size": drive.get("Size"),
            "mount": "",
        }
    # Card readers and some phones only appear as removable volumes.
    for part in psutil.disk_partitions(all=False):
        if "removable" in part.opts.lower() and not devices:
            devices[part.device] = {"device": part.device, "serial": "", "size": None, "mount": part.mountpoint}
    return devices


def _linux_removable(device: str) -> bool:
    name = Path(device).name.rstrip("0123456789")
    if name.startswith("nvme") or name.startswith("mmcblk"):
        name = name.rstrip("p")
    try:
        return Path(f"/sys/block/{name}/removable").read_text().strip() == "1"
    except OSError:
        return False


def _unix_devices() -> dict[str, dict]:
    devices: dict[str, dict] = {}
    for part in psutil.disk_partitions(all=False):
        removable = False
        if IS_MACOS:
            removable = part.mountpoint.startswith("/Volumes/") and "nobrowse" not in part.opts
        elif IS_LINUX:
            removable = _linux_removable(part.device) or part.mountpoint.startswith(("/media/", "/run/media/"))
        if not removable:
            continue
        size = None
        try:
            size = psutil.disk_usage(part.mountpoint).total
        except OSError:
            pass
        devices[part.device] = {
            "device": Path(part.mountpoint).name or part.device,
            "serial": "",
            "size": size,
            "mount": part.mountpoint,
        }
    return devices


class UsbMonitor:
    """Reports removable storage devices as they are attached and removed."""

    def __init__(self) -> None:
        self.known: dict[str, dict] | None = None

    def scan(self) -> list[dict]:
        current = _windows_devices() if IS_WINDOWS else _unix_devices()
        events: list[dict] = []
        if self.known is not None:
            for key, device in current.items():
                if key not in self.known:
                    events.append(self._event("connected", "Harici depolama aygıtı bağlandı", device))
            for key, device in self.known.items():
                if key not in current:
                    events.append(self._event("removed", "Harici depolama aygıtı çıkarıldı", device))
        self.known = current
        return events

    @staticmethod
    def _event(action: str, label: str, device: dict) -> dict:
        return {
            "category": "usb",
            "severity": "low" if action == "connected" else "info",
            "message": f"{label}: {device['device']}",
            "details": {"action": action, **device},
        }
