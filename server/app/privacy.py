"""Personal data of the people who use the panel, and an account of what the system stores about anyone.

A person can take a copy of what is stored under their account. When someone leaves, an administrator can
remove the account and replace the name in the working records (alerts, notes, cases) with a neutral one.
The audit log keeps the name: its entries are chained by digests, and a log whose entries can be rewritten
proves nothing. The inventory says so, together with how long each kind of record is kept.
"""

import secrets
from typing import Any

from sqlalchemy import Text, and_, cast, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import policy
from .asset_models import CaseEvidence, HostAsset
from .automation_models import ApiKey, CaseTask, CustomRule, Indicator, MaintenancePlan, SecondFactor, SoftwareRule, ThresholdProfile
from .models import Alert, AlertNote, AuditEntry, Baseline, Event, Host, MetricSample, Mute, ProcessSample, Snapshot, User
from .team_models import BlockedAgent, CaseReview, EnrollmentKey, HostNote, PanelSession
from .workbench_models import Case, CaseAlert, CaseNote, HostTag

FORMAT = 1
ROW_LIMIT = 10_000

# Every column that names a panel account. custom_rules.username is a condition on events, not an account,
# and audit_log is left alone on purpose; a test compares this list with the tables.
ACCOUNT_COLUMNS: tuple[Any, ...] = (
    Alert.acknowledged_by, Alert.resolved_by, Alert.assigned_to, AlertNote.username, Mute.created_by, Baseline.created_by,
    Host.maintenance_by, HostTag.created_by, Case.owner, Case.created_by, Case.closed_by, CaseAlert.added_by, CaseNote.username,
    CaseTask.created_by, CaseTask.done_by, CustomRule.created_by, Indicator.created_by, ThresholdProfile.updated_by,
    MaintenancePlan.created_by, ApiKey.created_by, SoftwareRule.created_by, HostAsset.updated_by, CaseEvidence.added_by,
    HostNote.username, CaseReview.updated_by, EnrollmentKey.created_by, BlockedAgent.blocked_by,
)


def _plain(row: Any, *names: str) -> dict[str, Any]:
    return {name: getattr(row, name) for name in names}


async def account_data(db: AsyncSession, user: User) -> dict[str, Any]:
    """Everything stored under an account in a form the person can read. Secrets are named, not shown."""
    name = user.username
    factor = await db.get(SecondFactor, user.id)

    async def rows(model: Any, condition: Any, *names: str) -> list[dict[str, Any]]:
        found = await db.scalars(select(model).where(condition).order_by(*model.__table__.primary_key).limit(ROW_LIMIT))
        return [_plain(row, *names) for row in found]

    return {
        "format": FORMAT,
        "account": {
            **_plain(user, "username", "full_name", "role", "created_at", "last_login"),
            "password": "yalnızca bcrypt özeti saklanır", "two_factor": factor is not None and factor.confirmed_at is not None,
        },
        "alerts": await rows(
            Alert, or_(Alert.acknowledged_by == name, Alert.resolved_by == name, Alert.assigned_to == name),
            "id", "title", "severity", "status", "acknowledged_by", "acknowledged_at", "assigned_to", "resolved_by", "resolved_at",
        ),
        "alert_notes": await rows(AlertNote, AlertNote.username == name, "id", "alert_id", "ts", "text"),
        "cases": await rows(
            Case, or_(Case.owner == name, Case.created_by == name, Case.closed_by == name),
            "id", "title", "status", "owner", "created_by", "created_at", "closed_by", "closed_at",
        ),
        "case_notes": await rows(CaseNote, CaseNote.username == name, "id", "case_id", "ts", "text"),
        "case_tasks": await rows(
            CaseTask, or_(CaseTask.created_by == name, CaseTask.done_by == name),
            "id", "case_id", "text", "created_by", "created_at", "done_by", "done_at",
        ),
        "host_notes": await rows(HostNote, HostNote.username == name, "id", "host_id", "ts", "text"),
        "sessions": await rows(PanelSession, PanelSession.user_id == user.id, "created_at", "last_used", "expires_at", "address", "client"),
        # Failed sign-ins are recorded under the name as it was typed.
        "audit_log": await rows(
            AuditEntry, func.lower(AuditEntry.username) == name.lower(), "id", "ts", "action", "target", "details", "address",
        ),
        "row_limit": ROW_LIMIT,
    }


async def anonymize(db: AsyncSession, username: str) -> tuple[str, int]:
    """Replace the name of an account in the working records. Returns the replacement and the number of values."""
    replacement = f"silinen-{secrets.token_hex(4)}"
    changed = 0
    for column in ACCOUNT_COLUMNS:
        result = await db.execute(
            update(column.class_).where(column == username).values({column.key: replacement})
            .execution_options(synchronize_session=False)
        )
        changed += result.rowcount or 0  # type: ignore[attr-defined]
    # Events the panel wrote about its own operators. The accounts of the monitored computers, which may
    # carry the same name, stay as the agents reported them.
    own = or_(Event.category == "alert", and_(Event.category == "agent", Event.message.startswith("Bakım modu")))
    for key in ("user", "assigned_to"):
        result = await db.execute(
            update(Event).where(own, Event.details[key].astext == username)
            .values(details=Event.details.op("||")(func.jsonb_build_object(cast(key, Text), cast(replacement, Text))))
            .execution_options(synchronize_session=False)
        )
        changed += result.rowcount or 0  # type: ignore[attr-defined]
    rota = policy.current("oncall")
    if username in rota["members"]:
        rota["members"] = [name for name in rota["members"] if name != username]
        rota["enabled"] = rota["enabled"] and bool(rota["members"])
        await policy.store(db, "oncall", rota)
        policy.remember("oncall", rota)
        changed += 1
    return replacement, changed


async def inventory(db: AsyncSession, retention: dict[str, Any]) -> list[dict[str, Any]]:
    """What is stored, why, for how long and how much of it there is."""

    async def count(*models: Any) -> int:
        return sum([await db.scalar(select(func.count()).select_from(model)) or 0 for model in models])

    def days(value: int) -> str:
        return f"{value} gün" if value else "Süresiz"

    entries: tuple[tuple[str, str, str, str, int], ...] = (
        ("Panel hesapları", "Ad, kullanıcı adı, parola özeti, son giriş, doğrulama uygulaması",
         "Panele erişimin yetkilendirilmesi", "Hesap silinene kadar", await count(User)),
        ("Açık panel oturumları", "Ağ adresi, tarayıcı bilgisi, son kullanım", "Kişinin kendi oturumlarını görüp kapatabilmesi",
         "Oturum kapanana veya süresi dolana kadar", await count(PanelSession)),
        ("Bilgisayar günlüğü", "Yazan kişi ve notun kendisi", "Bilgisayarla ilgili bilginin ekipte kalması",
         "Bilgisayar silinene kadar", await count(HostNote)),
        ("İşlem kaydı", "Kullanıcı adı, yapılan işlem, ağ adresi", "Hesap verebilirlik ve kötüye kullanımın saptanması",
         "Süresiz (özet zinciri)", await count(AuditEntry)),
        ("Olay kayıtları", "Oturum açan hesaplar, kaynak adresler, dosya ve aygıt adları", "Güvenlik olaylarının incelenmesi",
         days(retention["events_days"]), await count(Event)),
        ("Bilgisayarların son durumu", "Süreçler, bağlantılar, yerel hesaplar, açık oturumlar, yazılımlar",
         "Anlık izleme ve tespit", "Yeni bildirim gelene veya bilgisayar silinene kadar", await count(Snapshot)),
        ("Ölçümler", "İşlemci, bellek, disk ve ağ kullanımı, öne çıkan süreç adları", "Kapasite ve olağan dışı durum tespiti",
         days(retention["metrics_days"]), await count(MetricSample, ProcessSample)),
        ("Uyarılar", "Uyarının konusu olan hesap ve süreçler, ilgilenen kişi", "Olaylara müdahale",
         "Kapandıktan sonra " + days(retention["alerts_days"]).lower(), await count(Alert, AlertNote)),
        ("Vakalar", "Sahibi, notlar ve görevler", "İncelemelerin belgelenmesi", "Süresiz", await count(Case, CaseNote, CaseTask)),
        ("Varlık bilgileri", "Bilgisayarın kime ait olduğu, yeri", "Bir olayda doğru kişiye ulaşılması",
         "Bilgisayar silinene kadar", await count(HostAsset)),
    )
    return [
        {"title": title, "data": data, "purpose": purpose, "retention": kept, "records": records}
        for title, data, purpose, kept, records in entries
    ]
