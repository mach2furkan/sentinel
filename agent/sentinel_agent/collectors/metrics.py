import shutil
import time

import psutil

from ..platform_utils import IS_WINDOWS, as_list, powershell_json, run

IGNORED_FILESYSTEMS = {"squashfs", "tmpfs", "devtmpfs", "devfs", "overlay", "autofs", "proc", "sysfs", "cdfs", "udf"}


class MetricsCollector:
    def __init__(self, sensor_interval: float) -> None:
        self.sensor_interval = sensor_interval
        self._last_time: float | None = None
        self._last_net = None
        self._last_disk = None
        self._sensor_time = 0.0
        self._temperature: float | None = None
        self._gpu: dict | None = None
        self._has_nvidia = shutil.which("nvidia-smi") is not None
        psutil.cpu_percent(interval=None)

    def collect(self) -> dict:
        now = time.monotonic()
        elapsed = (now - self._last_time) if self._last_time else None
        self._last_time = now

        per_core = psutil.cpu_percent(interval=None, percpu=True)
        memory = psutil.virtual_memory()
        swap = psutil.swap_memory()
        net = psutil.net_io_counters()
        disk_io = psutil.disk_io_counters()

        def rate(current, previous, attr: str) -> float:
            if not elapsed or previous is None or current is None:
                return 0.0
            return max(0.0, (getattr(current, attr) - getattr(previous, attr)) / elapsed)

        metrics = {
            "cpu_percent": round(sum(per_core) / len(per_core), 1) if per_core else 0.0,
            "cpu_per_core": per_core,
            "cpu_freq_mhz": self._frequency(),
            "mem_total": memory.total,
            "mem_used": memory.total - memory.available,
            "mem_percent": memory.percent,
            "swap_total": swap.total,
            "swap_percent": swap.percent,
            "disks": self._disks(),
            "disk_read_rate": rate(disk_io, self._last_disk, "read_bytes"),
            "disk_write_rate": rate(disk_io, self._last_disk, "write_bytes"),
            "net_sent_rate": rate(net, self._last_net, "bytes_sent"),
            "net_recv_rate": rate(net, self._last_net, "bytes_recv"),
            "uptime_seconds": int(time.time() - psutil.boot_time()),
        }
        self._last_net, self._last_disk = net, disk_io

        if time.time() - self._sensor_time >= self.sensor_interval:
            self._sensor_time = time.time()
            self._temperature = self._read_temperature()
            self._gpu = self._read_gpu()
        metrics["temperature_c"] = self._temperature
        metrics["gpu"] = self._gpu

        battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
        if battery:
            metrics["battery"] = {"percent": round(battery.percent), "plugged": battery.power_plugged}
        return metrics

    @staticmethod
    def _frequency() -> float | None:
        try:
            freq = psutil.cpu_freq()
            return round(freq.current) if freq and freq.current else None
        except (OSError, NotImplementedError, AttributeError):
            return None

    @staticmethod
    def _disks() -> list[dict]:
        disks, seen = [], set()
        for part in psutil.disk_partitions(all=False):
            if part.fstype.lower() in IGNORED_FILESYSTEMS or part.device in seen:
                continue
            if part.mountpoint.startswith(("/System/Volumes/", "/Library/Developer/", "/snap/", "/boot/efi")):
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            if usage.total == 0:
                continue
            seen.add(part.device)
            disks.append({
                "mount": part.mountpoint,
                "device": part.device,
                "fstype": part.fstype,
                "total": usage.total,
                "used": usage.used,
                "percent": usage.percent,
            })
        return disks

    @staticmethod
    def _read_temperature() -> float | None:
        if hasattr(psutil, "sensors_temperatures"):
            try:
                readings = psutil.sensors_temperatures()
            except OSError:
                readings = {}
            values = [t.current for group in readings.values() for t in group if t.current and t.current > 0]
            if values:
                return round(max(values), 1)
        if IS_WINDOWS:
            # Requires administrative rights and ACPI thermal zone support on the board.
            zones = powershell_json(
                "Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature "
                "| Select-Object CurrentTemperature",
                timeout=10,
            )
            values = [z["CurrentTemperature"] / 10 - 273.15 for z in as_list(zones) if z.get("CurrentTemperature")]
            if values:
                return round(max(values), 1)
        return None

    def _read_gpu(self) -> dict | None:
        if self._has_nvidia:
            output = run([
                "nvidia-smi",
                "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                "--format=csv,noheader,nounits",
            ], timeout=8)
            if output and output.strip():
                try:
                    name, util, used, total, temp = [part.strip() for part in output.strip().splitlines()[0].split(",")]
                    return {
                        "name": name,
                        "util_percent": float(util),
                        "mem_percent": round(float(used) / float(total) * 100, 1) if float(total) else None,
                        "temperature_c": float(temp),
                    }
                except ValueError:
                    pass
        if IS_WINDOWS:
            info = powershell_json("Get-CimInstance Win32_VideoController | Select-Object -First 1 Name", timeout=10)
            if isinstance(info, dict) and info.get("Name"):
                return {"name": info["Name"], "util_percent": None, "mem_percent": None, "temperature_c": None}
        return None
