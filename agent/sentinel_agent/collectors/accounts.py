"""Local accounts of the computer and which of them are administrators.

The records of the operating system are read in one place per platform and interpreted by functions
that take plain values, so the interpretation can be checked on every platform.
"""

import logging
from collections.abc import Iterable
from typing import Any

from ..platform_utils import IS_MACOS, IS_WINDOWS, powershell_records

log = logging.getLogger("sentinel.agent")

ACCOUNT_LIMIT = 500
ADMIN_GROUPS = ("sudo", "wheel", "admin")
# Accounts of people start here; the numbers below belong to services. The highest ones are placeholders.
FIRST_UID_LINUX = 1000
FIRST_UID_MACOS = 500
NOBODY_UID = 65534
ADMINISTRATORS_SID = "S-1-5-32-544"


def _ordered(accounts: list[dict]) -> list[dict]:
    """Administrators first, so that a list that has to be cut never loses one of them."""
    return sorted(accounts, key=lambda account: (not account["admin"], account["name"].lower()))[:ACCOUNT_LIMIT]


def parse_unix(
    users: Iterable[tuple[str, int, int, str]], groups: Iterable[tuple[str, int, list[str]]], first_uid: int
) -> list[dict]:
    """Accounts from (name, uid, primary gid, shell) and (group name, gid, members) records."""
    admin_names: set[str] = set()
    admin_gids: set[int] = set()
    for group, gid, members in groups:
        if group in ADMIN_GROUPS:
            admin_gids.add(gid)
            admin_names.update(members)
    accounts: dict[str, dict] = {}
    for name, uid, gid, shell in users:
        if name in accounts or not (uid == 0 or first_uid <= uid < NOBODY_UID):
            continue
        accounts[name] = {
            "name": name,
            "uid": str(uid),
            "admin": uid == 0 or name in admin_names or gid in admin_gids,
            "disabled": shell.endswith(("nologin", "false")),
        }
    return _ordered(list(accounts.values()))


def _sid(value: Any) -> str:
    """PowerShell writes a security identifier as text or as an object that holds the text."""
    if isinstance(value, dict):
        value = value.get("Value")
    return str(value or "")


def parse_windows(users: list[Any], administrators: list[Any]) -> list[dict]:
    """Accounts from the records of Get-LocalUser and of the members of the Administrators group.

    A member that is not a local account (a domain user or group) is listed under its full name.
    """
    admins = {_sid(member.get("SID")): str(member.get("Name") or "") for member in administrators if isinstance(member, dict)}
    admins.pop("", None)
    accounts: list[dict] = []
    for user in users:
        if not isinstance(user, dict) or not user.get("Name"):
            continue
        sid, enabled = _sid(user.get("SID")), user.get("Enabled")
        accounts.append({
            "name": str(user["Name"]),
            "uid": sid,
            "admin": admins.pop(sid, None) is not None,
            "disabled": not enabled if isinstance(enabled, bool) else None,
        })
    accounts += [{"name": name or sid, "uid": sid, "admin": True, "disabled": None} for sid, name in admins.items()]
    return _ordered(accounts)


def _read_windows() -> list[dict] | None:
    users = powershell_records("Get-LocalUser | Select-Object Name, Enabled, SID")
    administrators = powershell_records(f"Get-LocalGroupMember -SID {ADMINISTRATORS_SID} | Select-Object Name, SID")
    # Without either list it is unknown who is an administrator; an incomplete answer would look like a change.
    if not users or administrators is None:
        return None
    return parse_windows(users, administrators)


def _read_unix() -> list[dict]:
    import grp
    import pwd

    return parse_unix(
        ((user.pw_name, user.pw_uid, user.pw_gid, user.pw_shell) for user in pwd.getpwall()),
        ((group.gr_name, group.gr_gid, list(group.gr_mem)) for group in grp.getgrall()),
        FIRST_UID_MACOS if IS_MACOS else FIRST_UID_LINUX,
    )


def collect_accounts() -> list[dict] | None:
    """The local accounts, or None when the operating system did not give them."""
    try:
        return _read_windows() if IS_WINDOWS else _read_unix()
    except Exception:  # noqa: BLE001 - unknown accounts are reported as unknown, never as an error of the audit
        log.exception("Yerel hesaplar okunamadı")
        return None
