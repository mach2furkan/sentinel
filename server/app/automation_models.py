"""Tables of the automation and governance features.

They live apart from models.py; importing this module registers them with `Base.metadata`, so
schema.upgrade creates them in new and existing databases.
"""

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base
from .models import utcnow


class CustomRule(Base):
    """A detection rule an operator wrote: which events it looks for and how many of them raise an alert."""

    __tablename__ = "custom_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    severity: Mapped[str] = mapped_column(String(16))
    # Conditions on the events. An empty one matches everything; all of them must hold.
    category: Mapped[str] = mapped_column(String(32), default="")
    contains: Mapped[str] = mapped_column(String(200), default="")
    username: Mapped[str] = mapped_column(String(128), default="")
    tag: Mapped[str] = mapped_column(String(32), default="")
    threshold: Mapped[int] = mapped_column(Integer, default=1)
    window_minutes: Mapped[int] = mapped_column(Integer, default=10)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Indicator(Base):
    """An indicator of compromise: a value that must not be seen anywhere in the fleet."""

    __tablename__ = "indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16), default="high")
    note: Mapped[str] = mapped_column(String(500), default="")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("kind", "value", name="uq_indicators_kind_value"),)


class ThresholdProfile(Base):
    """Thresholds that replace the general ones on every host that carries a tag."""

    __tablename__ = "threshold_profiles"

    tag: Mapped[str] = mapped_column(String(32), primary_key=True)
    overrides: Mapped[dict] = mapped_column(JSONB)
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MaintenancePlan(Base):
    """A maintenance window that repeats every week on the hosts of a tag, or on the whole fleet."""

    __tablename__ = "maintenance_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    tag: Mapped[str] = mapped_column(String(32), default="")
    # ISO weekdays (1 is Monday) on which the window starts, in the zone given by utc_offset minutes.
    days: Mapped[list] = mapped_column(JSONB)
    start_minute: Mapped[int] = mapped_column(Integer)
    duration_minutes: Mapped[int] = mapped_column(Integer)
    utc_offset: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CaseTask(Base):
    """One step of the work on a case."""

    __tablename__ = "case_tasks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    text: Mapped[str] = mapped_column(Text)
    done: Mapped[bool] = mapped_column(Boolean, default=False)
    done_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiKey(Base):
    """A key another program reads the API with. Only its digest is stored; it can never change anything."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SecondFactor(Base):
    """The authenticator application of an account (see twofactor.py)."""

    __tablename__ = "second_factors"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    secret: Mapped[str] = mapped_column(String(160))
    # NULL until the user has proved with a first code that the application was set up.
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Time step of the last accepted code; a code is good for one sign-in only.
    last_step: Mapped[int] = mapped_column(BigInteger, default=0)
    recovery: Mapped[list] = mapped_column(JSONB, default=list)


class SoftwareRule(Base):
    """A program that must not be installed, or the oldest version of it that is allowed."""

    __tablename__ = "software_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # "forbidden" or "minimum" (see software_policy.KINDS).
    kind: Mapped[str] = mapped_column(String(16))
    # The name of the program; * stands for any text.
    pattern: Mapped[str] = mapped_column(String(200))
    minimum: Mapped[str] = mapped_column(String(80), default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    note: Mapped[str] = mapped_column(String(500), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("kind", "pattern", name="uq_software_rules_kind_pattern"),)
