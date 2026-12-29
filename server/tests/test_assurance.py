"""Software policy, exports, e-mail, the audit seal, the access policy, personal data and the database backup."""

import asyncio
import json
import re
import threading
import zipfile
from datetime import datetime, timedelta, timezone

import asyncpg
import pytest
from sqlalchemy import String, delete, select, update

from app import archive, audit, exports, passwords, policy, privacy, software_policy, twofactor
from app.config import Settings
from app.db import Base, SessionLocal
from app.models import AuditEntry
from app.notifier import MailNotifier, build_mail, mailer, notifier
from app.software_policy import RuleView

from .conftest import ADMIN_PASSWORD, TEST_DATABASE_URL

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def in_db(client, work, commit=True):
    async def execute():
        async with SessionLocal() as db:
            result = await work(db)
            await (db.commit() if commit else db.rollback())
            return result

    return client.portal.call(execute)


def program(name, version="1.0", vendor=""):
    return {"name": name, "version": version, "vendor": vendor}


def active(client, headers, agent, prefix="software."):
    items = client.get("/api/alerts", params={"host_id": agent.host_id, "status": "active"}, headers=headers).json()["items"]
    return {item["rule_key"].split(":")[0]: item for item in items if item["rule_key"].startswith(prefix)}


# Versions and rules -------------------------------------------------------------------------


@pytest.mark.parametrize("older, newer", [
    ("1.9", "1.10"), ("1.2-rc1", "1.2"), ("1.2-beta2", "1.2-rc1"), ("1.1.1a", "1.1.1b"), ("1.1.1", "1.1.1a"),
    ("9.0.65", "10.0"), ("3.0.8-1ubuntu1", "3.0.10-1"), ("1:2.3", "2.4"), ("v1.2", "1.3"), ("2023.12.1", "2024.1"),
])
def test_versions_are_compared_by_their_parts(older, newer):
    assert software_policy.is_older(older, newer) is True
    assert software_policy.is_older(newer, older) is False


def test_versions_that_are_equal_or_not_comparable():
    assert software_policy.is_older("1.2", "1.2.0") is False and software_policy.is_older("1.2.0", "1.2") is False
    assert software_policy.is_older("7.1+build9", "7.1") is False
    assert software_policy.is_older("", "1.0") is None and software_policy.is_older("bilinmiyor", "1.0") is None
    assert software_policy.is_older("0.0", "0.1") is True


def test_rules_match_whole_names_and_the_star():
    programs = [program("AnyDesk", "7"), program("AnyDesk Client", "7"), program("Tool [x64]", "2.0"), program("OpenSSL", "")]
    names = lambda pattern, kind="forbidden", minimum="": [  # noqa: E731
        item["name"] for item in software_policy.violations(RuleView(1, kind, pattern, minimum, "high", ""), programs)
    ]
    assert names("anydesk") == ["AnyDesk"] and names("anydesk*") == ["AnyDesk", "AnyDesk Client"]
    assert names("tool [x64]") == ["Tool [x64]"], "brackets are part of the name, not a set of characters"
    assert names("openssl", "minimum", "3.0") == [], "a program without a version is not judged"
    assert names("tool*", "minimum", "2.1") == ["Tool [x64]"]


def test_a_rule_raises_one_alert_however_many_programs_break_it():
    found = software_policy.findings([RuleView(4, "forbidden", "p*", "", "high", "Yasak.")], [program(f"p{n}") for n in range(30)])
    assert len(found) == 1 and found[0].rule_key == "software.forbidden:4"
    assert found[0].details["total"] == 30 and len(found[0].details["programs"]) == 20 and "10 program daha" in found[0].description


def test_policy_from_the_report_to_the_alert_and_back(client, admin, viewer, agent):
    agent.ingest(software=[program("Kural AnyDesk", "7.1"), program("Kural OpenSSL", "3.0.2")])
    assert active(client, admin, agent) == {}
    url = "/api/software/policy"
    body = {"kind": "forbidden", "pattern": " kural anydesk* ", "severity": "high", "note": "Uzaktan erişim yasak."}
    assert client.post(url, json=body, headers=viewer).status_code == 403
    first = client.post(url, json=body, headers=admin)
    assert first.status_code == 201 and first.json()["pattern"] == "kural anydesk*"
    # The programs that are already known are checked at once, without waiting for the next report.
    alert = active(client, admin, agent)["software.forbidden"]
    assert alert["severity"] == "high" and "Uzaktan erişim yasak." in alert["description"]
    assert client.get(f"/api/alerts/{alert['id']}/evidence", headers=admin).json()["playbook"]["key"] == "software"
    assert client.post(url, json=body, headers=admin).status_code == 409

    minimum = client.post(url, json={"kind": "minimum", "pattern": "Kural OpenSSL", "minimum": "3.0.8"}, headers=admin).json()
    assert set(active(client, admin, agent)) == {"software.forbidden", "software.outdated"}
    listed = {rule["pattern"]: rule for rule in client.get(url, headers=viewer).json()["rules"]}
    assert listed["Kural OpenSSL"]["hosts"][0]["programs"] == [{"name": "Kural OpenSSL", "version": "3.0.2"}]

    agent.ingest(software=[program("Kural OpenSSL", "3.0.9")])
    assert active(client, admin, agent) == {}, "removing and updating the programs closes the alerts"
    agent.ingest(software=[program("Kural OpenSSL", "3.0.1")])
    assert set(active(client, admin, agent)) == {"software.outdated"}
    changed = {**{key: minimum[key] for key in ("kind", "pattern", "severity", "note")}, "minimum": "3.0.8", "enabled": False}
    assert client.put(f"{url}/{minimum['id']}", json=changed, headers=admin).status_code == 200
    assert active(client, admin, agent) == {}, "a rule that is switched off closes its alerts"
    for rule in (first.json(), minimum):
        assert client.delete(f"{url}/{rule['id']}", headers=admin).status_code == 204
    assert client.delete(f"{url}/{minimum['id']}", headers=admin).status_code == 404


@pytest.mark.parametrize("body", [
    {"kind": "forbidden", "pattern": "***"}, {"kind": "minimum", "pattern": "openssl"},
    {"kind": "minimum", "pattern": "openssl", "minimum": "son"}, {"kind": "other", "pattern": "openssl"},
])
def test_a_rule_that_cannot_work_is_refused(client, admin, body):
    assert client.post("/api/software/policy", json=body, headers=admin).status_code == 422


def test_the_settings_backup_carries_the_software_policy(client, admin):
    rule = client.post("/api/software/policy", json={"kind": "forbidden", "pattern": "yedekteki program"}, headers=admin).json()
    document = client.get("/api/automation/backup", headers=admin).json()
    assert [item["pattern"] for item in document["software"]] == ["yedekteki program"]
    client.delete(f"/api/software/policy/{rule['id']}", headers=admin)
    assert client.post("/api/automation/backup", json=document, headers=admin).json()["software"] == 1
    rules = client.get("/api/software/policy", headers=admin).json()["rules"]
    assert [item["pattern"] for item in rules] == ["yedekteki program"]
    client.delete(f"/api/software/policy/{rules[0]['id']}", headers=admin)


# Exports ------------------------------------------------------------------------------------


def test_sbom_of_a_host(client, viewer, agent):
    url = f"/api/hosts/{agent.host_id}/sbom"
    assert client.get(url, headers=viewer).status_code == 409 and client.get("/api/hosts/yok/sbom", headers=viewer).status_code == 404
    agent.ingest(software=[program("Örnek", "1.0", "Yayıncı"), program("Sürümsüz", "")])
    response = client.get(url, headers=viewer)
    document = response.json()
    assert "vnd.cyclonedx+json" in response.headers["content-type"] and ".cdx.json" in response.headers["content-disposition"]
    assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.6"
    assert document["components"][1:] == [
        {"type": "application", "bom-ref": "program-1", "name": "Sürümsüz"} if item["name"] == "Sürümsüz" else item
        for item in document["components"][1:]
    ]
    assert {item["name"]: item.get("publisher") for item in document["components"]}["Örnek"] == "Yayıncı"
    references = [item["bom-ref"] for item in document["components"]]
    assert len(set(references)) == len(references)


def test_navigator_layer(client, viewer, admin, agent):
    agent.ingest(events=[{"category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"}}])
    for measure in ("rules", "active", "recent"):
        layer = client.get("/api/mitre/layer", params={"measure": measure}, headers=viewer).json()
        assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
        techniques = {item["techniqueID"]: item for item in layer["techniques"]}
        assert len(techniques) == len(layer["techniques"]) and techniques["T1070.001"]["score"] >= 1
        assert layer["gradient"]["maxValue"] == max(item["score"] for item in layer["techniques"])
    assert client.get("/api/mitre/layer", params={"measure": "x"}, headers=viewer).status_code == 422


def test_stix_patterns():
    assert exports.stix_pattern("ip", "203.0.113.7") == "[ipv4-addr:value = '203.0.113.7']"
    assert exports.stix_pattern("ip", "203.0.113.0/24") == "[ipv4-addr:value ISSUBSET '203.0.113.0/24']"
    assert exports.stix_pattern("ip", "2001:db8::1") == "[ipv6-addr:value = '2001:db8::1']"
    assert exports.stix_pattern("user", "o'neil\\x") == "[user-account:account_login = 'o\\'neil\\\\x']"


def test_indicator_exports(client, admin, viewer):
    lines = "198.51.100.77, =komut\nsüreç: disari-aktarilan"
    assert client.post("/api/automation/indicators/import", json={"text": lines}, headers=admin).json()["added"] == 2
    url = "/api/automation/indicators/export"
    assert client.get(url, headers=viewer).status_code == 403
    text = client.get(url, headers=admin).content.decode("utf-8-sig")
    assert "ip;198.51.100.77;high;'=komut;" in text, "a note cannot become a formula in a spreadsheet"
    bundle = client.get(url, params={"format": "stix"}, headers=admin).json()
    named = {item["name"]: item for item in bundle["objects"]}
    assert named["198.51.100.77"]["description"] == "=komut" and named["disari-aktarilan"]["labels"] == ["severity:high"]
    again = client.get(url, params={"format": "stix"}, headers=admin).json()
    assert {item["id"] for item in again["objects"]} == {item["id"] for item in bundle["objects"]}, "identifiers are stable"
    for item in client.get("/api/automation/indicators", params={"limit": 500}, headers=admin).json()["items"]:
        if item["value"] in named:
            client.delete(f"/api/automation/indicators/{item['id']}", headers=admin)


def test_an_empty_bundle_has_no_objects():
    assert "objects" not in exports.stix_bundle([])


def test_calendar_moves_the_weekday_with_the_zone():
    plan = {"id": 3, "name": "Gece, yedek; " + "ş" * 60, "tag": "sunucu", "days": [1, 3], "start_minute": 60, "duration_minutes": 90,
            "utc_offset": 180}
    text = exports.calendar([plan], NOW)
    assert "RRULE:FREQ=WEEKLY;BYDAY=TU,SU" in text, "01:00 on Monday and Wednesday in Turkey is the evening before in UTC"
    # NOW is a Monday; the window of that day is the first one and began on Sunday evening.
    assert "DTSTART:20261227T220000Z" in text and "DURATION:PT90M" in text
    assert all(len(line.encode()) <= 75 for line in text.split("\r\n"))
    assert "Gece\\, yedek\\; " in text.replace("\r\n ", "") and text.endswith("END:VCALENDAR\r\n")


def test_plans_as_calendar(client, admin, viewer):
    body = {"name": "Takvim planı", "days": [6], "start_minute": 120, "duration_minutes": 60, "utc_offset": 180}
    on = client.post("/api/automation/plans", json=body, headers=admin).json()
    off = client.post("/api/automation/plans", json={**body, "name": "Kapalı plan", "enabled": False}, headers=admin).json()
    response = client.get("/api/automation/plans.ics", headers=viewer)
    assert response.headers["content-type"].startswith("text/calendar")
    assert "Takvim planı" in response.text and "Kapalı plan" not in response.text
    for plan in (on, off):
        client.delete(f"/api/automation/plans/{plan['id']}", headers=admin)


# E-mail ---------------------------------------------------------------------------------------


class MailServer(threading.Thread):
    """A mail server that takes letters over a plain connection and keeps them."""

    def __init__(self, refuse=False):
        super().__init__(daemon=True)
        self.letters, self.commands, self.refuse, self.port = [], [], refuse, 0
        self.ready, self.loop = threading.Event(), asyncio.new_event_loop()

    async def _serve(self, reader, writer):
        def answer(text):
            writer.write(text.encode() + b"\r\n")

        answer("220 deneme")
        while line := (await reader.readline()).decode().strip():
            self.commands.append(line)
            word = line.split()[0].upper()
            if word == "EHLO":
                answer("250-deneme\r\n250 SMTPUTF8")
            elif word == "RCPT" and self.refuse:
                answer("550 yok")
            elif word == "DATA":
                answer("354 devam")
                letter = await reader.readuntil(b"\r\n.\r\n")
                self.letters.append(letter.decode())
                answer("250 tamam")
            elif word == "QUIT":
                answer("221 güle güle")
                break
            else:
                answer("250 tamam")
            await writer.drain()
        writer.close()

    def run(self):
        async def begin():
            server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
            self.port = server.sockets[0].getsockname()[1]
            self.ready.set()

        self.loop.run_until_complete(begin())
        self.loop.run_forever()

    def __enter__(self):
        self.start()
        self.ready.wait(5)
        return self

    def __exit__(self, *_):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.join(5)
        self.loop.close()


def mail_settings(port=25, **changes):
    return Settings(**{"smtp_host": "127.0.0.1", "smtp_port": port, "smtp_security": "none", "smtp_from": "sentinel@ornek.test",
                       "smtp_to": "bir@ornek.test, iki@ornek.test,", **changes})


MESSAGE = {"text": "Şüpheli süreç bulundu",
           "alert": {"severity": "critical", "hostname": "PC-1\r\nBcc: baska@ornek.test", "title": "Süreç"}}


def test_a_letter_cannot_be_given_extra_headers():
    mail = build_mail(MESSAGE, "a@ornek.test", ["b@ornek.test"])
    assert mail["Subject"] == "Sentinel [Kritik] PC-1 Bcc: baska@ornek.test: Süreç" and mail["Bcc"] is None
    assert build_mail({"type": "digest", "text": "x"}, "a@ornek.test", ["b@ornek.test"])["Subject"] == "Sentinel Günlük özet"


def test_mail_reaches_the_server():
    with MailServer() as server:
        channel = MailNotifier(mail_settings(server.port))
        assert channel.enabled and channel.receivers == ["bir@ornek.test", "iki@ornek.test"]
        assert asyncio.run(channel.deliver_now(MESSAGE))["ok"]
        assert [line for line in server.commands if line.upper().startswith("RCPT")] and len(server.letters) == 1
        assert "To: bir@ornek.test, iki@ornek.test" in server.letters[0]


def test_mail_failures_are_told_in_words():
    def outcome(settings):
        return asyncio.run(MailNotifier(settings).deliver_now(MESSAGE))["error"]

    assert "Şifrelenmemiş" in outcome(mail_settings(smtp_username="u", smtp_password="gizli"))
    with MailServer() as server:
        assert "desteklemiyor" in outcome(mail_settings(server.port, smtp_security="starttls", smtp_username="u", smtp_password="gizli"))
        assert not any(line.upper().startswith(("AUTH", "MAIL")) for line in server.commands), "nothing is sent unencrypted"
    with MailServer(refuse=True) as server:
        assert outcome(mail_settings(server.port))
    assert not MailNotifier(mail_settings(smtp_to=" , ")).enabled


def test_alerts_go_out_on_both_channels(client, admin, viewer, agent):
    assert client.post("/api/notifications/test", params={"channel": "mail"}, headers=admin).status_code == 409
    before = mailer.settings
    with MailServer() as server:
        mailer.settings = mail_settings(server.port)
        try:
            assert client.post("/api/notifications/test", params={"channel": "mail"}, headers=viewer).status_code == 403
            assert client.post("/api/notifications/test", params={"channel": "mail"}, headers=admin).json()["ok"]
            agent.ingest(events=[
                {"category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"}},
            ])
            assert len(mailer.queue) == 1 and not notifier.queue
            client.portal.call(mailer.flush, None)
            state = client.get("/api/notifications", headers=viewer).json()["mail"]
            assert state["enabled"] and state["receivers"] == 2 and [item["ok"] for item in state["deliveries"]] == [True, True]
            assert "ornek.test" not in json.dumps(state), "addresses are not shown to viewers"
        finally:
            mailer.settings = before
            mailer.queue.clear()
            mailer.deliveries.clear()


# Audit seal --------------------------------------------------------------------------------------


def test_seal_finds_what_the_chain_alone_cannot(client, admin, viewer):
    assert client.post("/api/audit/seal", headers=viewer).status_code == 403
    seal = client.post("/api/audit/seal", headers=admin).json()
    body = {key: seal[key] for key in ("format", "last_id", "entries", "head")}
    client.get("/api/automation/backup", headers=admin)
    result = client.post("/api/audit/seal/verify", json=body, headers=admin).json()
    assert result["valid"] and result["added"] == 1 and result["covered"] == seal["entries"]
    assert client.post("/api/audit/seal/verify", json={**body, "head": "x"}, headers=admin).status_code == 422
    other = client.post("/api/audit/seal/verify", json={**body, "head": "0" * 64}, headers=admin).json()
    assert other["problem"] == "changed"

    async def tampered(db, change):
        await change(db)
        await db.flush()
        return (await audit.verify(db))["valid"], (await audit.verify_seal(db, seal["last_id"], seal["entries"], seal["head"]))["problem"]

    async def cut(db):
        await db.execute(delete(AuditEntry).where(AuditEntry.id >= seal["last_id"]))

    async def rewrite(db):
        """Somebody changes an entry and computes every later digest again."""
        await db.execute(update(AuditEntry).where(AuditEntry.id == seal["last_id"]).values(username="baskasi"))
        previous = None
        for entry in await db.scalars(select(AuditEntry).order_by(AuditEntry.id).execution_options(populate_existing=True)):
            if entry.hash is None:
                continue
            entry.prev_hash = previous.hash if previous else entry.prev_hash
            entry.hash = audit.digest(entry)
            previous = entry

    assert in_db(client, lambda db: tampered(db, cut), commit=False) == (True, "missing")
    assert in_db(client, lambda db: tampered(db, rewrite), commit=False) == (True, "changed")
    assert client.get("/api/audit/verify", headers=admin).json()["valid"], "the attempts above were rolled back"


# Access policy --------------------------------------------------------------------------------------


def test_password_rules():
    rules = {"min_length": 10, "mixed": True, "block_common": True}
    reason = lambda password, **changes: passwords.problem(password, "ayse.kaya", {**rules, **changes})  # noqa: E731
    assert "en az 10" in reason("Kisa-1") and "en az üçünü" in reason("yalnizkucukharf") and reason("Uzun-parola-1") is None
    assert "yaygın" in reason("Password123", mixed=False) and "yaygın" in reason("abababababab", mixed=False)
    assert "aynı olamaz" in reason("Ayse.Kaya", min_length=8, mixed=False)
    assert reason("password123", mixed=False, block_common=False) is None
    assert all(word == word.lower() and len(word) >= passwords.MINIMUM_LENGTH for word in passwords.COMMON)


def test_the_password_policy_holds_everywhere(client, admin, viewer):
    assert client.put("/api/settings/access", json={}, headers=viewer).status_code == 403
    value = {"min_length": 14, "mixed": True, "block_common": True, "admin_2fa": False}
    assert client.put("/api/settings/access", json={**value, "min_length": 4}, headers=admin).status_code == 422
    assert client.put("/api/settings/access", json=value, headers=admin).json() == value
    try:
        account = {"username": "ilke.deneme", "password": "yeterince uzun ama tek tur"}
        refused = client.post("/api/users", json=account, headers=admin)
        assert refused.status_code == 422 and "en az üçünü" in refused.json()["detail"]
        user = client.post("/api/users", json={**account, "password": "Yeterince-uzun-1"}, headers=admin).json()
        assert client.patch(f"/api/users/{user['id']}", json={"password": "Kisa-parola1"}, headers=admin).status_code == 422
        token = client.post("/api/auth/login", json={"username": "ilke.deneme", "password": "Yeterince-uzun-1"}).json()["token"]
        change = {"current_password": "Yeterince-uzun-1", "new_password": "Yeterince-uzun-1"}
        own = {"Authorization": f"Bearer {token}"}
        assert "aynı olamaz" in client.post("/api/auth/password", json=change, headers=own).json()["detail"]
        assert client.post("/api/auth/password", json={**change, "new_password": "Baska-uzun-parola-2"}, headers=own).status_code == 200
        client.delete(f"/api/users/{user['id']}", headers=admin)
    finally:
        client.put("/api/settings/access", json=policy.ACCESS_DEFAULTS, headers=admin)


def test_administrators_must_set_up_the_second_factor(client, admin):
    value = {**policy.ACCESS_DEFAULTS, "admin_2fa": True}
    refused = client.put("/api/settings/access", json=value, headers=admin)
    assert refused.status_code == 409, "whoever turns it on would lock themselves out"

    account = {"username": "ikinci.yonetici", "password": "ikinci-yonetici-parolasi"}
    user = client.post("/api/users", json={**account, "role": "admin"}, headers=admin).json()
    signed = client.post("/api/auth/login", json=account).json()
    second = {"Authorization": f"Bearer {signed['token']}"}
    assert signed["user"]["must_enable_2fa"] is False

    def turn_on(headers):
        setup = client.post("/api/auth/2fa/setup", headers=headers).json()
        raw = twofactor.base64.b32decode(setup["secret"] + "=" * (-len(setup["secret"]) % 8))
        step = int(datetime.now(timezone.utc).timestamp()) // 30
        return client.post("/api/auth/2fa/enable", json={"code": twofactor.code_at(raw, step)}, headers=headers)

    assert turn_on(admin).status_code == 200
    try:
        assert client.put("/api/settings/access", json=value, headers=admin).status_code == 200
        assert client.get("/api/auth/me", headers=second).json()["must_enable_2fa"] is True
        blocked = client.get("/api/users", headers=second)
        assert blocked.status_code == 403 and "zorunlu" in blocked.json()["detail"]
        assert client.get("/api/overview", headers=second).status_code == 200, "reading stays possible"
        assert turn_on(second).status_code == 200
        assert client.get("/api/users", headers=second).status_code == 200
        off = client.post("/api/auth/2fa/disable", json={"password": account["password"]}, headers=second)
        assert off.status_code == 409
    finally:
        client.put("/api/settings/access", json=policy.ACCESS_DEFAULTS, headers=admin)
        assert client.post("/api/auth/2fa/disable", json={"password": ADMIN_PASSWORD}, headers=admin).status_code == 204
        client.delete(f"/api/users/{user['id']}", headers=admin)


# Personal data -----------------------------------------------------------------------------------------


def test_every_column_that_names_an_account_is_known():
    # The owner of a computer is a person or a department, written by hand; it is not a panel account.
    left_alone = {"custom_rules.username", "audit_log.username", "users.username", "host_assets.owner"}
    suspicious = re.compile(r"(_by|username|owner|assigned_to)$")
    named = {
        f"{table.name}.{column.name}" for table in Base.metadata.tables.values() for column in table.columns
        if suspicious.search(column.name) and isinstance(column.type, String)
    }
    assert named - left_alone == {f"{column.class_.__tablename__}.{column.key}" for column in privacy.ACCOUNT_COLUMNS}


def test_personal_data_can_be_taken_and_removed(client, admin, viewer, agent):
    account = {"username": "ayrilan.kisi", "password": "ayrilan-kisi-parolasi"}
    user = client.post("/api/users", json={**account, "role": "admin"}, headers=admin).json()
    own = {"Authorization": f"Bearer {client.post('/api/auth/login', json=account).json()['token']}"}
    agent.ingest(events=[{"category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"}}])
    alert = client.get("/api/alerts", params={"host_id": agent.host_id, "status": "active"}, headers=own).json()["items"][0]
    client.post(f"/api/alerts/{alert['id']}/acknowledge", headers=own)
    client.post(f"/api/alerts/{alert['id']}/notes", json={"text": "Bakıyorum"}, headers=own)
    client.post(f"/api/hosts/{agent.host_id}/maintenance", json={"hours": 1, "reason": "deneme"}, headers=own)
    agent.ingest(events=[{"category": "log", "severity": "info", "message": "Oturum", "details": {"user": "ayrilan.kisi"}}])
    case = client.post("/api/cases", json={"title": "Ayrılanın vakası", "severity": "low"}, headers=own).json()

    document = client.get("/api/auth/data", headers=own).json()
    assert document["alert_notes"][0]["text"] == "Bakıyorum" and [item["id"] for item in document["cases"]] == [case["id"]]
    assert any(entry["action"] == "auth.login" for entry in document["audit_log"])
    assert "$2" not in json.dumps(document), "no digest of the password"
    url = f"/api/users/{user['id']}"
    assert client.get(f"{url}/data", headers=viewer).status_code == 403
    assert client.get(f"{url}/data", headers=admin).json()["account"]["username"] == "ayrilan.kisi"
    assert client.post(f"{url}/anonymize", headers=own).status_code == 400, "not the own account"

    result = client.post(f"{url}/anonymize", headers=admin).json()
    assert result["changed"] >= 3 and result["replacement"].startswith("silinen-")
    assert client.get("/api/auth/me", headers=own).status_code == 401
    evidence = client.get(f"/api/alerts/{alert['id']}/evidence", headers=admin).json()
    evidence["events"] = [item for item in evidence["events"] if item["message"] != "Oturum"]
    assert "ayrilan.kisi" not in json.dumps(evidence) and result["replacement"] in json.dumps(evidence)
    assert "ayrilan.kisi" not in client.get(f"/api/cases/{case['id']}", headers=admin).text
    events = client.get("/api/events", params={"host_id": agent.host_id, "limit": 100}, headers=admin).json()["items"]
    left = [item["message"] for item in events if "ayrilan.kisi" in json.dumps(item)]
    assert left == ["Oturum"], "what an agent reported about a computer is not the account of the panel"
    entry = client.get("/api/audit", params={"action": "user.anonymize"}, headers=admin).json()["items"][0]
    assert entry["target"] == "ayrilan.kisi" and result["replacement"] not in json.dumps(entry)
    assert client.get("/api/audit/verify", headers=admin).json()["valid"]
    assert client.post(f"{url}/anonymize", headers=admin).status_code == 404


def test_the_inventory_follows_the_storage_periods(client, viewer):
    entries = {item["title"]: item for item in client.get("/api/privacy/inventory", headers=viewer).json()}
    assert entries["Olay kayıtları"]["retention"] == f"{policy.current('retention')['events_days']} gün"
    assert entries["Panel hesapları"]["records"] >= 2 and entries["Uyarılar"]["retention"] == "Kapandıktan sonra süresiz"


# Database backup ------------------------------------------------------------------------------------------


@pytest.fixture
def spare_database():
    """A database of its own: a restoration wants to be alone."""
    url = TEST_DATABASE_URL + "_arsiv"
    options = archive._options(url)
    name = options.pop("database")

    async def recreate(create):
        connection = await asyncpg.connect(database="postgres", **options)
        try:
            await connection.execute(f'DROP DATABASE IF EXISTS "{name}"')
            if create:
                await connection.execute(f'CREATE DATABASE "{name}"')
        finally:
            await connection.close()

    asyncio.run(recreate(True))
    yield url
    asyncio.run(recreate(False))


def test_backup_and_restoration(client, admin, agent, tmp_path, spare_database, monkeypatch):
    agent.ingest(
        metrics={"cpu_percent": 12.5}, software=[program('Tırnaklı "ad", ç', "1;2")],
        events=[{"category": "log", "severity": "info", "message": "satır\nsonu, \\N ve \"tırnak\"", "details": {"boş": "", "yok": None}}],
    )
    path = tmp_path / "yedek.zip"
    manifest = asyncio.run(archive.backup(TEST_DATABASE_URL, path))
    assert path.stat().st_mode & 0o077 == 0 and [item.name for item in tmp_path.iterdir()] == ["yedek.zip"]
    rows = {entry["name"]: entry["rows"] for entry in manifest["tables"]}
    assert rows["hosts"] >= 1 and rows["events"] >= 1 and set(rows) == set(Base.metadata.tables)

    async def contents(url):
        connection = await asyncpg.connect(**archive._options(url))
        try:
            return {name: await connection.fetch(f'SELECT * FROM "{name}" ORDER BY 1, 2') for name in sorted(rows)}, \
                await connection.fetchval("SELECT nextval(pg_get_serial_sequence('events', 'id'))")
        finally:
            await connection.close()

    for _ in range(2):  # Into an empty database, then over one that holds data.
        asyncio.run(archive.restore(spare_database, path))
    original, _ = asyncio.run(contents(TEST_DATABASE_URL))
    restored, following = asyncio.run(contents(spare_database))
    assert restored == original, "every value is the same, quotes, line ends and NULL included"
    assert following == max(row["id"] for row in original["events"]) + 1

    monkeypatch.setattr(archive, "get_settings", lambda: Settings(database_url=spare_database))
    assert archive.main(["check", str(path)]) == 0 and archive.main(["restore", str(path)]) == 1, "it wants to be confirmed"

    # A file that was changed, one that is no backup and one of a newer version change nothing.
    broken, newer = tmp_path / "bozuk.zip", tmp_path / "yeni.zip"
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(broken, "w") as first, zipfile.ZipFile(newer, "w") as second:
        for name in source.namelist():
            data = source.read(name)
            first.writestr(name, data.replace(b"admin", b"nimda") if name == "users.csv" else data)
            second.writestr(name, json.dumps({**manifest, "version": "9.0", "tables": [*manifest["tables"], {
                "name": "gelecek", "columns": [], "rows": 0, "sha256": archive.hashlib.sha256(b"").hexdigest(),
            }]}) if name == archive.MANIFEST else data)
        second.writestr("gelecek.csv", b"")
    (tmp_path / "metin.zip").write_text("yedek değil")
    for name, words in ((broken, "users"), (newer, "gelecek"), (tmp_path / "metin.zip", "geçerli"), (tmp_path / "yok.zip", "bulunamadı")):
        with pytest.raises(archive.ArchiveError, match=words):
            asyncio.run(archive.restore(spare_database, name))
    assert asyncio.run(contents(spare_database))[0] == original


def test_a_database_in_use_is_not_replaced(client, admin, tmp_path):
    path = tmp_path / "yedek.zip"
    asyncio.run(archive.backup(TEST_DATABASE_URL, path))
    # The test client holds connections to this database, as a running server would.
    client.get("/api/overview", headers=admin)
    with pytest.raises(archive.ArchiveError, match="sunucuyu durdurun"):
        asyncio.run(archive.restore(TEST_DATABASE_URL, path))


def test_backup_of_a_database_without_tables(tmp_path, spare_database):
    with pytest.raises(archive.ArchiveError, match="bir kez başlatın"):
        asyncio.run(archive.backup(spare_database, tmp_path / "bos.zip"))
    assert list(tmp_path.iterdir()) == []


def test_timestamps_of_the_bundle_have_an_order():
    base = {"kind": "ip", "value": "192.0.2.1", "severity": "low", "note": "", "created_at": NOW}
    ends = {"objects": [exports.stix_bundle([{**base, "expires_at": end}])["objects"][1] for end in (NOW, NOW + timedelta(days=1))]}
    assert "valid_until" not in ends["objects"][0] and ends["objects"][1]["valid_until"] == "2026-12-29T12:00:00.000Z"
