from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from . import sanitize


def _text(limit: int) -> BeforeValidator:
    """Shortens a reported string to the size of its column instead of refusing the whole request."""
    return BeforeValidator(lambda value: sanitize.text(value, limit))


class ApiModel(BaseModel):
    """Base of every request body: strips what PostgreSQL cannot store before the fields are validated.

    The whole body is repaired once, here. Models that only occur inside a request body (SystemInfo,
    AgentEvent) therefore derive from BaseModel and do not repeat the pass for every nested record.
    """

    @model_validator(mode="before")
    @classmethod
    def _storable(cls, data: Any) -> Any:
        return sanitize.storable(data)


class NoteCreate(ApiModel):
    text: str = Field(min_length=1, max_length=2000)

    @field_validator("text")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Not boş olamaz")
        return value


class LoginRequest(ApiModel):
    username: str = Field(max_length=128)
    password: str = Field(max_length=1024)
    # One-time or recovery code, for accounts with a second factor.
    code: str | None = Field(default=None, max_length=32)


class SystemInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    hostname: Annotated[str, _text(255)] = ""
    os_name: Annotated[str, _text(64)] = ""
    os_version: Annotated[str, _text(255)] = ""
    arch: Annotated[str, _text(32)] = ""
    ip_address: Annotated[str, _text(64)] = ""
    cpu_model: Annotated[str, _text(255)] = ""
    cpu_cores: Annotated[int, BeforeValidator(sanitize.integer)] = 0
    memory_total: Annotated[int, BeforeValidator(lambda value: sanitize.integer(value, 0, sanitize.INT64_MAX))] = 0
    agent_version: Annotated[str, _text(32)] = ""


class EnrollRequest(ApiModel):
    enrollment_key: str
    machine_id: str = Field(min_length=4, max_length=128)
    system: SystemInfo


class AgentEvent(BaseModel):
    # Set by the agent once per event and kept when the event is sent again.
    id: Annotated[str | None, BeforeValidator(lambda value: sanitize.text(value, 64) or None)] = None
    ts: datetime | None = None
    category: Annotated[str, _text(32)]
    severity: Annotated[str, _text(16)] = "info"
    # A long record is shortened, not refused: the agent cannot repair it and would send it again.
    message: Annotated[str, _text(2000)]
    details: dict[str, Any] | None = None


class IngestPayload(ApiModel):
    model_config = ConfigDict(extra="ignore")

    system: SystemInfo | None = None
    # The agent's own clock at the moment it sent the report.
    sent_at: datetime | None = None
    metrics: dict[str, Any] | None = None
    processes: list[dict[str, Any]] | None = None
    connections: list[dict[str, Any]] | None = None
    listening: list[dict[str, Any]] | None = None
    security: dict[str, Any] | None = None
    # Users signed in to the computer. Agents older than this field do not send it.
    sessions: list[dict[str, Any]] | None = None
    # Local accounts of the computer and the state of the agent's own collectors, likewise.
    accounts: list[dict[str, Any]] | None = None
    agent_status: dict[str, Any] | None = None
    # Installed programs, sent when the list was read again.
    software: list[dict[str, Any]] | None = None
    events: list[AgentEvent] = Field(default_factory=list, max_length=500)

    @field_validator("processes", "connections", "listening", "sessions", "accounts", "software", mode="before")
    @classmethod
    def _records(cls, value: Any) -> Any:
        return sanitize.records(value) if isinstance(value, list) else value

    @field_validator("metrics")
    @classmethod
    def _metrics(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return None if value is None else sanitize.metrics(value)

    @field_validator("security")
    @classmethod
    def _security(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return None if value is None else sanitize.security(value)


class HostUpdate(ApiModel):
    display_name: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=500)


class UserCreate(ApiModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    full_name: str = Field(default="", max_length=128)
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="viewer", pattern="^(admin|viewer)$")


class UserUpdate(ApiModel):
    role: Literal["admin", "viewer"] | None = None
    full_name: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, min_length=8, max_length=128)


class PasswordChange(ApiModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class MuteCreate(ApiModel):
    rule_prefix: str = Field(min_length=3, max_length=255)
    host_id: str | None = None
    hours: float = Field(gt=0, le=24 * 30)
    reason: str = Field(default="", max_length=500)


AlertId = Annotated[int, Field(ge=1, le=sanitize.INT64_MAX)]


Resolution = Literal["true_positive", "false_positive", "expected", "test"]


class AlertResolve(ApiModel):
    # What the alert turned out to be. Optional: an alert can be closed without a judgement.
    resolution: Resolution | None = None


class AlertAssign(ApiModel):
    # The new owner of the alert; null leaves it without one. Required, so that an empty body clears nothing.
    username: str | None = Field(max_length=64)


class AlertBulk(ApiModel):
    ids: list[AlertId] = Field(min_length=1, max_length=200)
    action: Literal["acknowledge", "resolve", "assign"]
    username: str | None = Field(default=None, max_length=64)
    resolution: Resolution | None = None

    @field_validator("ids")
    @classmethod
    def _unique(cls, value: list[int]) -> list[int]:
        return list(dict.fromkeys(value))


class MaintenanceStart(ApiModel):
    hours: float = Field(gt=0, le=24 * 7)
    reason: str = Field(default="", max_length=500)
