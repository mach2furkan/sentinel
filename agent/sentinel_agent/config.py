import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def default_data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return base / "Sentinel"
    return Path.home() / ".sentinel-agent"


@dataclass
class Config:
    server_url: str = "http://localhost:8000"
    enrollment_key: str = ""
    data_dir: Path = field(default_factory=default_data_dir)
    verify_tls: bool = True

    metrics_interval: float = 5.0
    process_interval: float = 15.0
    security_interval: float = 300.0
    integrity_interval: float = 60.0
    usb_interval: float = 10.0
    log_interval: float = 30.0
    sensor_interval: float = 30.0
    software_interval: float = 3600.0

    process_limit: int = 60
    connection_limit: int = 400
    integrity_paths: list[str] = field(default_factory=list)

    # Operating system log forwarding (Windows Event Log, systemd journal, macOS unified log).
    log_collection: bool = True
    log_limit: int = 200

    @property
    def state_file(self) -> Path:
        return self.data_dir / "state.json"

    @property
    def integrity_file(self) -> Path:
        return self.data_dir / "integrity.json"

    @property
    def spool_file(self) -> Path:
        return self.data_dir / "events.spool.json"


class ConfigError(ValueError):
    """The configuration cannot be used; the message says which setting and why."""


INTERVAL_LIMITS = {
    "metrics_interval": (1, 3600), "process_interval": (1, 3600), "security_interval": (10, 86400),
    "integrity_interval": (5, 86400), "usb_interval": (1, 3600), "log_interval": (5, 3600), "sensor_interval": (1, 3600),
    "software_interval": (60, 86400),
}
COUNT_LIMITS = {"process_limit": (1, 2000), "connection_limit": (1, 5000), "log_limit": (1, 400)}


def validate(config: Config) -> None:
    """Reject settings that would make the agent fail later or behave in a surprising way."""
    problems: list[str] = []
    parts = urlsplit(config.server_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        problems.append(f"server_url: http:// veya https:// ile başlayan bir adres olmalı (verilen: {config.server_url!r})")
    for name, (low, high) in {**INTERVAL_LIMITS, **COUNT_LIMITS}.items():
        value = getattr(config, name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            problems.append(f"{name}: sayı olmalı (verilen: {value!r})")
        elif not low <= value <= high:
            problems.append(f"{name}: {low} ile {high} arasında olmalı (verilen: {value})")
    for name in ("verify_tls", "log_collection"):
        if not isinstance(getattr(config, name), bool):
            problems.append(f"{name}: true veya false olmalı")
    if not isinstance(config.integrity_paths, list) or not all(isinstance(item, str) for item in config.integrity_paths):
        problems.append("integrity_paths: dosya yollarından oluşan bir liste olmalı")
    if problems:
        raise ConfigError("Yapılandırma geçersiz:\n  " + "\n  ".join(problems))


def default_integrity_paths() -> list[str]:
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        return [
            rf"{root}\System32\drivers\etc\hosts",
            rf"{root}\System32\drivers\etc\services",
            rf"{root}\win.ini",
        ]
    return ["/etc/hosts", "/etc/passwd", "/etc/ssh/sshd_config"]


def load_config(path: Path | None, overrides: dict) -> Config:
    values: dict = {}
    if path and path.exists():
        try:
            with path.open("rb") as handle:
                values = tomllib.load(handle)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Yapılandırma dosyası okunamadı ({path}): {exc}") from exc

    for env, key in (("SENTINEL_SERVER_URL", "server_url"), ("SENTINEL_ENROLLMENT_KEY", "enrollment_key")):
        if os.environ.get(env):
            values[key] = os.environ[env]
    values.update({key: value for key, value in overrides.items() if value is not None})

    known = set(Config.__dataclass_fields__)
    unknown = sorted(set(values) - known)
    if unknown:
        raise ConfigError("Yapılandırma geçersiz:\n  bilinmeyen ayar: " + ", ".join(unknown))
    config = Config(**{key: value for key, value in values.items() if key in known})
    config.data_dir = Path(config.data_dir)
    config.server_url = str(config.server_url).rstrip("/")
    if not config.integrity_paths:
        config.integrity_paths = default_integrity_paths()
    validate(config)
    return config
