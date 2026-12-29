"""The account inventory: interpretation of the records of every platform, and the real reading of this one."""

from sentinel_agent.collectors import accounts
from sentinel_agent.collectors.accounts import collect_accounts, parse_unix, parse_windows


def by_name(items: list[dict]) -> dict[str, dict]:
    return {item["name"]: item for item in items}


def test_linux_accounts_leave_out_services_and_find_administrators():
    users = [
        ("root", 0, 0, "/bin/bash"),
        ("daemon", 1, 1, "/usr/sbin/nologin"),
        ("ayse", 1000, 1000, "/bin/bash"),
        ("mehmet", 1001, 27, "/bin/zsh"),
        ("eski", 1002, 1002, "/usr/sbin/nologin"),
        ("kapali", 1003, 1003, "/bin/false"),
        ("nobody", 65534, 65534, "/usr/sbin/nologin"),
    ]
    groups = [("sudo", 27, ["ayse"]), ("docker", 998, ["eski"])]
    found = by_name(parse_unix(users, groups, accounts.FIRST_UID_LINUX))
    assert set(found) == {"root", "ayse", "mehmet", "eski", "kapali"}
    assert found["root"] == {"name": "root", "uid": "0", "admin": True, "disabled": False}
    assert found["ayse"]["admin"], "a member of the group"
    assert found["mehmet"]["admin"], "the group is the primary one of the account"
    assert not found["eski"]["admin"] and found["eski"]["disabled"] and found["kapali"]["disabled"]


def test_macos_accounts_start_at_a_lower_number():
    users = [("_spotlight", 89, 89, "/usr/bin/false"), ("elif", 501, 20, "/bin/zsh"), ("konuk", 502, 20, "/bin/zsh"),
             ("nobody", 4294967294, 4294967294, "/usr/bin/false")]
    found = by_name(parse_unix(users, [("admin", 80, ["root", "elif"]), ("staff", 20, ["root"])], accounts.FIRST_UID_MACOS))
    assert set(found) == {"elif", "konuk"}
    assert found["elif"]["admin"] and not found["konuk"]["admin"]


def test_windows_accounts_are_matched_with_the_group_by_their_identifier():
    users = [
        {"Name": "Administrator", "Enabled": False, "SID": {"BinaryLength": 28, "Value": "S-1-5-21-1-500"}},
        {"Name": "ayse", "Enabled": True, "SID": "S-1-5-21-1-1001"},
        {"Name": "zeki", "Enabled": None, "SID": "S-1-5-21-1-1002"},
        {"Enabled": True}, "bozuk",
    ]
    members = [
        {"Name": "PC-1\\Administrator", "SID": {"Value": "S-1-5-21-1-500"}},
        {"Name": "KURUM\\Domain Admins", "SID": "S-1-5-21-9-512"},
    ]
    found = by_name(parse_windows(users, members))
    assert set(found) == {"Administrator", "ayse", "zeki", "KURUM\\Domain Admins"}
    assert found["Administrator"] == {"name": "Administrator", "uid": "S-1-5-21-1-500", "admin": True, "disabled": True}
    assert not found["ayse"]["admin"] and found["ayse"]["disabled"] is False and found["zeki"]["disabled"] is None
    assert found["KURUM\\Domain Admins"]["admin"], "a member from the domain is an administrator of this computer too"


def test_a_long_list_keeps_its_administrators():
    users = [(f"k{index:04}", 1000 + index, 100, "/bin/sh") for index in range(700)]
    found = parse_unix(users, [("wheel", 10, ["k0699"])], accounts.FIRST_UID_LINUX)
    assert len(found) == accounts.ACCOUNT_LIMIT and found[0]["name"] == "k0699"


def test_windows_reading_is_unknown_when_either_list_is_missing(monkeypatch):
    monkeypatch.setattr(accounts, "IS_WINDOWS", True)
    answers: dict[str, list | None] = {"Get-LocalUser": [{"Name": "ayse", "Enabled": True, "SID": "S-1"}], "Get-LocalGroupMember": None}
    monkeypatch.setattr(accounts, "powershell_records", lambda script: answers[script.split()[0]])
    assert collect_accounts() is None
    answers["Get-LocalGroupMember"] = []
    assert collect_accounts() == [{"name": "ayse", "uid": "S-1", "admin": False, "disabled": False}]
    answers["Get-LocalUser"] = None
    assert collect_accounts() is None


def test_accounts_of_this_computer():
    found = collect_accounts()
    # A computer whose account commands are unavailable answers None; an answer has the reported shape.
    if found is not None:
        assert found and all(set(item) == {"name", "uid", "admin", "disabled"} for item in found)
        assert any(item["admin"] for item in found)


def test_a_failing_reading_is_unknown(monkeypatch):
    def broken():
        raise OSError("okunamadı")

    monkeypatch.setattr(accounts, "_read_windows", broken)
    monkeypatch.setattr(accounts, "_read_unix", broken)
    assert collect_accounts() is None
