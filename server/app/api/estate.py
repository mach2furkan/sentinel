"""The fleet as an estate: whose computers they are, groups, silent ones, and how alerts were dealt with over time."""

from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from pydantic import Field, field_validator
from sqlalchemy import case, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, automation, estate, rules
from ..asset_models import HostAsset
from ..config import get_settings
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..history import history_cache
from ..hub import hub
from ..models import Alert, Host, User, utcnow
from ..schemas import ApiModel
from ..serializers import host_status
from ..thresholds import get_thresholds
from ..workbench_models import HostTag
from .reports import _stamp, csv_response

router = APIRouter(prefix="/api", tags=["estate"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
FAMILY = func.split_part(Alert.rule_key, ":", 1)
ACTIVE = ("open", "acknowledged")
ASSET_FIELDS = ("criticality", "owner", "location", "asset_no", "note")


# Asset register -----------------------------------------------------------------------------


class AssetBody(ApiModel):
    criticality: Literal["low", "normal", "high", "critical"] = "normal"
    owner: str = Field(default="", max_length=128)
    location: str = Field(default="", max_length=128)
    asset_no: str = Field(default="", max_length=64)
    note: str = Field(default="", max_length=500)

    @field_validator("owner", "location", "asset_no", "note", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value


def _asset_out(asset: HostAsset | None) -> dict[str, Any]:
    if asset is None:
        return {**AssetBody().model_dump(), "updated_by": None, "updated_at": None}
    return {**{key: getattr(asset, key) for key in ASSET_FIELDS}, "updated_by": asset.updated_by, "updated_at": asset.updated_at}


async def _register(db: AsyncSession) -> list[dict[str, Any]]:
    active = {host_id: count for host_id, count in await db.execute(
        select(Alert.host_id, func.count()).where(Alert.status.in_(ACTIVE)).group_by(Alert.host_id)
    )}
    rows = [{
        "host_id": host.id, "name": host.display_name or host.hostname, "hostname": host.hostname, "os_name": host.os_name,
        "ip_address": host.ip_address, "status": host_status(host), "risk_score": host.risk_score, "active_alerts": active.get(host.id, 0),
        **_asset_out(asset), "recorded": asset is not None,
        "priority": estate.priority(host.risk_score, asset.criticality if asset else "normal"),
    } for host, asset in await db.execute(select(Host, HostAsset).outerjoin(HostAsset, HostAsset.host_id == Host.id))]
    return sorted(rows, key=lambda row: (-row["priority"], -row["risk_score"], row["name"].lower()))


@router.get("/fleet/assets")
async def assets(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """Every computer with what was recorded about it, the most pressing first."""
    return await _register(db)


@router.get("/fleet/assets.csv")
async def assets_csv(db: AsyncSession = Depends(get_db)) -> Response:
    return csv_response(
        "sentinel-varliklar.csv",
        ["Bilgisayar", "Ağ Adı", "IP Adresi", "İşletim Sistemi", "Kritiklik", "Sahibi", "Yeri", "Demirbaş No", "Risk", "Öncelik",
         "Etkin Uyarı", "Not", "Güncelleme"],
        [[row["name"], row["hostname"], row["ip_address"], row["os_name"], estate.CRITICALITY_LABEL[row["criticality"]], row["owner"],
          row["location"], row["asset_no"], row["risk_score"], row["priority"],
          row["active_alerts"], row["note"], _stamp(row["updated_at"])]
         for row in await _register(db)],
    )


@router.get("/hosts/{host_id}/asset")
async def host_asset(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    host = await db.get(Host, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    found = _asset_out(await db.get(HostAsset, host_id))
    return {**found, "priority": estate.priority(host.risk_score, found["criticality"])}


@router.put("/hosts/{host_id}/asset")
async def save_host_asset(
    host_id: str, body: AssetBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    host = await db.get(Host, host_id, with_for_update=True)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    asset = await db.get(HostAsset, host_id)
    if asset is None:
        asset = HostAsset(host_id=host_id)
        db.add(asset)
    for key, value in body.model_dump().items():
        setattr(asset, key, value)
    asset.updated_by, asset.updated_at = user.username, utcnow()
    await audit.record(db, user.username, "host.asset", host.hostname, body.model_dump(), request)
    result = {**_asset_out(asset), "priority": estate.priority(host.risk_score, asset.criticality)}
    await db.commit()
    await hub.broadcast({"type": "host", "host_id": host_id})
    return result


# Groups ---------------------------------------------------------------------------------------


@router.get("/fleet/groups")
async def groups(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The state of every tag: how many computers carry it, how they are and what is open on them."""
    online_since = utcnow() - timedelta(seconds=get_settings().offline_after_seconds)
    severities = ("critical", "high", "medium", "low")
    alerts = (
        select(Alert.host_id, *(func.count().filter(Alert.severity == name).label(name) for name in severities))
        .where(Alert.status.in_(ACTIVE)).group_by(Alert.host_id).subquery()
    )
    figures = [
        func.count(), func.count().filter(Host.last_seen >= online_since), func.avg(Host.risk_score), func.max(Host.risk_score),
        *(func.coalesce(func.sum(alerts.c[name]), 0) for name in severities),
    ]

    def out(tag: str | None, row: Any) -> dict[str, Any]:
        hosts, online, average, highest, *counts = row
        return {"tag": tag, "hosts": hosts, "online": online, "average_risk": round(float(average or 0), 1), "highest_risk": highest or 0,
                "alerts": {name: int(count) for name, count in zip(severities, counts, strict=True)}}

    tagged = await db.execute(
        select(HostTag.tag, *figures).select_from(HostTag).join(Host, Host.id == HostTag.host_id)
        .outerjoin(alerts, alerts.c.host_id == Host.id).group_by(HostTag.tag)
    )
    found = [out(tag, row) for tag, *row in tagged]
    rest = (await db.execute(
        select(*figures).select_from(Host).outerjoin(alerts, alerts.c.host_id == Host.id).where(Host.id.not_in(select(HostTag.host_id)))
    )).one()
    return {
        "groups": sorted(found, key=lambda item: (-item["alerts"]["critical"], -item["average_risk"], item["tag"])),
        "untagged": out(None, rest) if rest[0] else None,
    }


# Silent computers --------------------------------------------------------------------------------


Days = Annotated[int, Field(ge=1, le=3650)]


def _silent(days: int) -> Any:
    # A computer that never reported counts from its registration.
    return func.coalesce(Host.last_seen, Host.enrolled_at) < utcnow() - timedelta(days=days)


@router.get("/fleet/stale")
async def stale(days: int = Query(default=30, ge=1, le=3650), db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """Computers that have not reported for a long time: probably retired, but still counted everywhere."""
    rows = await db.execute(
        select(Host, HostAsset).outerjoin(HostAsset, HostAsset.host_id == Host.id).where(_silent(days))
        .order_by(func.coalesce(Host.last_seen, Host.enrolled_at)).limit(1000)
    )
    return [{
        "host_id": host.id, "name": host.display_name or host.hostname, "os_name": host.os_name, "ip_address": host.ip_address,
        "last_seen": host.last_seen, "enrolled_at": host.enrolled_at, "owner": asset.owner if asset else "",
        "location": asset.location if asset else "",
    } for host, asset in rows]


class RemoveBody(ApiModel):
    days: Days
    host_ids: list[Annotated[str, Field(max_length=32)]] = Field(min_length=1, max_length=200)


@router.post("/fleet/stale/remove")
async def remove_stale(
    body: RemoveBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Delete retired computers with everything stored about them. One that has reported meanwhile is kept."""
    hosts = list(await db.scalars(
        select(Host).where(Host.id.in_(body.host_ids), _silent(body.days)).order_by(Host.id).with_for_update()
    ))
    removed = [host.id for host in hosts]
    if hosts:
        await audit.record(
            db, user.username, "host.remove_stale", f"{len(hosts)} bilgisayar",
            {"days": body.days, "hosts": [host.hostname for host in hosts]}, request,
        )
    for host in hosts:
        await db.delete(host)
    await db.commit()
    for host_id in removed:
        history_cache.discard(host_id)
        await hub.broadcast({"type": "host", "host_id": host_id})
    automation.invalidate()
    return {"removed": len(removed), "kept": len(set(body.host_ids)) - len(removed)}


# Earlier alerts of the same rule ---------------------------------------------------------------------


@router.get("/alerts/{alert_id}/history")
async def alert_history(alert_id: Annotated[int, Path(ge=1, le=2**63 - 1)], db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """How earlier alerts of the same rule ended, here and on other computers: the experience behind the next decision."""
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Uyarı bulunamadı")
    same = (FAMILY == rules.rule_family(alert.rule_key), Alert.id != alert.id, Alert.first_seen <= alert.first_seen)
    total, here, closed_by_people = (await db.execute(
        select(func.count(), func.count().filter(Alert.host_id == alert.host_id),
               func.percentile_cont(0.5).within_group(func.extract("epoch", Alert.resolved_at - Alert.first_seen) / 60)
               .filter(Alert.resolved_at.is_not(None), Alert.resolved_by != estate.SYSTEM))
        .where(*same)
    )).one()
    outcomes = {name: count for name, count in await db.execute(
        select(Alert.resolution, func.count()).where(*same, Alert.resolution.is_not(None)).group_by(Alert.resolution)
    )}
    recent = await db.execute(
        select(Alert, NAME).join(Host, Host.id == Alert.host_id).where(*same)
        # The same computer first, then the ones a person judged.
        .order_by(case((Alert.host_id == alert.host_id, 0), else_=1), case((Alert.resolution.is_not(None), 0), else_=1),
                  Alert.first_seen.desc()).limit(5)
    )
    return {
        "total": total, "same_host": here, "outcomes": outcomes,
        "median_minutes": round(float(closed_by_people), 1) if closed_by_people is not None else None,
        "recent": [{
            "id": item.id, "hostname": name, "host_id": item.host_id, "title": item.title, "first_seen": item.first_seen,
            "resolved_at": item.resolved_at, "resolved_by": item.resolved_by, "resolution": item.resolution, "status": item.status,
        } for item, name in recent],
    }


# Response trend and threshold suggestions ----------------------------------------------------------------


@router.get("/reports/response-trend")
async def response_trend(weeks: int = Query(default=12, ge=2, le=52), db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    now = utcnow()
    rows = await db.execute(
        select(Alert.first_seen, Alert.acknowledged_at, Alert.resolved_at, Alert.resolved_by, Alert.resolution)
        .where(Alert.first_seen >= now - timedelta(weeks=weeks))
    )
    return estate.response_trend([tuple(row) for row in rows], now, weeks)


SUGGESTION_DAYS = 7
JUDGED_DAYS = 90


@router.get("/thresholds/suggestions")
async def threshold_suggestions(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The performance thresholds beside what was measured in the last week and how their alerts were judged."""
    thresholds = await get_thresholds(db)
    now = utcnow()
    counts = {family: tuple(row) for family, *row in await db.execute(
        select(FAMILY, func.count().filter(Alert.first_seen >= now - timedelta(days=30)), func.count(Alert.resolution),
               func.count().filter(Alert.resolution.in_(("false_positive", "expected"))))
        .where(Alert.first_seen >= now - timedelta(days=JUDGED_DAYS), Alert.rule_key.like("perf.%")).group_by(FAMILY)
    )}
    # The column names come from the constant above, never from a request. -1 marks a reading that was not available.
    columns = ", ".join(
        f"percentile_cont(0.99) WITHIN GROUP (ORDER BY nullif({column}, -1)) AS {column}_p99, count(nullif({column}, -1)) AS {column}_n, "
        f"count(*) FILTER (WHERE {column} >= :{column}) AS {column}_over"
        for _, _, column, _, _, _ in estate.TUNABLE
    )
    per_host = (await db.execute(
        text(f"SELECT host_id, {columns} FROM metric_samples WHERE ts >= :since GROUP BY host_id"),  # noqa: S608
        {"since": now - timedelta(days=SUGGESTION_DAYS), **{column: thresholds[key] for key, _, column, _, _, _ in estate.TUNABLE}},
    )).mappings().all()
    items = []
    for key, rule, column, label, unit, highest in estate.TUNABLE:
        levels = [row[f"{column}_p99"] for row in per_host if row[f"{column}_p99"] is not None]
        samples, over = (sum(row[f"{column}_{part}"] for row in per_host) for part in ("n", "over"))
        alerts, judged, noise = counts.get(rule, (0, 0, 0))
        p99 = round(float(max(levels)), 1) if levels else None
        items.append({
            "key": key, "rule": rule, "label": label, "unit": unit, "current": thresholds[key], "p99": p99,
            "samples": samples, "over": over, "alerts": alerts, "judged": judged, "noise": noise,
            **estate.suggest(thresholds[key], p99, samples, alerts, judged, noise, highest),
        })
    return {"days": SUGGESTION_DAYS, "items": items}
