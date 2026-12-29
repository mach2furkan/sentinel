from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel"

    secret_key: str = "change-this-secret-key"
    access_token_minutes: int = 480

    admin_username: str = "admin"
    admin_password: str = "admin"
    admin_full_name: str = "Sistem Yöneticisi"

    # Shared secret an agent presents once to obtain its own host token.
    enrollment_key: str = "change-this-enrollment-key"

    # Empty value disables log shipping.
    elasticsearch_url: str = ""
    elasticsearch_index_prefix: str = "sentinel"

    kibana_url: str = ""
    grafana_url: str = ""

    retention_days: int = 14
    offline_after_seconds: int = 90

    cors_origins: str = ""

    # Newly opened alerts at or above the given severity are posted to this address. Empty disables it.
    webhook_url: str = ""
    webhook_min_severity: str = "high"
    # Signs every message with HMAC-SHA256, so that the receiver can tell it from a forged one. Empty sends none.
    webhook_secret: str = ""

    # The same alerts as RFC 5424 syslog lines in CEF, for a SIEM. Empty host disables it.
    syslog_host: str = ""
    syslog_port: int = 514
    syslog_protocol: Literal["udp", "tcp", "tls"] = "udp"
    # Certificate file of an own authority, for a receiver whose certificate no public one signed (tls only).
    syslog_ca: str = ""
    syslog_min_severity: str = "low"

    # The same alerts by e-mail. Sent when a server, a sender and at least one receiver are given.
    smtp_host: str = ""
    smtp_port: int = 587
    # starttls (port 587), tls (port 465) or none (a relay on the own network, without a password).
    smtp_security: Literal["starttls", "tls", "none"] = "starttls"
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    # Receivers, separated by commas.
    smtp_to: str = ""
    smtp_min_severity: str = "high"

    # Directory the automatic database backups are written to. Empty disables them.
    backup_dir: str = ""

    # Bearer token a Prometheus server presents to read /api/metrics. Empty disables the endpoint.
    metrics_token: str = ""

    # Largest request body the server reads. An agent report is a few hundred kilobytes at most.
    max_body_bytes: int = 5 * 1024 * 1024

    # Hosts whose recent measurements are kept in memory between their reports (under 100 KB each).
    # Zero reads the history from the database on every report.
    history_cache_hosts: int = 2000

    # Directory of the built web panel. Empty when a separate web server (Nginx) serves it.
    web_dir: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()


# Values that appear in this repository: the built-in defaults above and the placeholders of .env.example.
PUBLISHED_PREFIXES = ("change-this-", "degistirin-")


def published_secrets(settings: Settings) -> list[str]:
    """Environment variables of the secrets that still hold a value anyone can read in the repository.

    With such a signing key a visitor can issue an administrator session for themselves; with such an
    enrollment key any computer can register as an agent. run.py replaces the placeholders with random
    values; this check covers a server started another way, for example with a copied .env.example.
    """
    secrets = {
        "SENTINEL_SECRET_KEY": settings.secret_key,
        "SENTINEL_ENROLLMENT_KEY": settings.enrollment_key,
        "SENTINEL_ADMIN_PASSWORD": settings.admin_password,
        "SENTINEL_METRICS_TOKEN": settings.metrics_token,
    }
    return [
        name for name, value in secrets.items()
        if value.startswith(PUBLISHED_PREFIXES) or (name == "SENTINEL_ADMIN_PASSWORD" and value == "admin")
    ]
