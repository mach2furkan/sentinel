"""Programs installed on the computer, with their versions.

Each platform keeps its own register: the uninstall entries of the Windows registry, the package
database of Linux, the application bundles of macOS. Reading and interpreting are separate, so the
interpretation can be checked on every platform.
"""

import logging
import plistlib
from collections.abc import Iterable
from pathlib import Path

from ..platform_utils import IS_MACOS, IS_WINDOWS, run

log = logging.getLogger("sentinel.agent")

PROGRAM_LIMIT = 5000
FIELD = "\x1f"
DPKG = ["dpkg-query", "-W", f"-f=${{db:Status-Status}}{FIELD}${{Package}}{FIELD}${{Version}}{FIELD}${{Maintainer}}\\n"]
RPM = ["rpm", "-qa", "--qf", f"installed{FIELD}%{{NAME}}{FIELD}%{{VERSION}}-%{{RELEASE}}{FIELD}%{{VENDOR}}\\n"]
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UNINSTALL_32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"


def _ordered(programs: Iterable[dict[str, str]]) -> list[dict[str, str]]:
    """One entry per name and version, by name."""
    found = {(item["name"].lower(), item["version"]): item for item in programs if item["name"]}
    return [found[key] for key in sorted(found)][:PROGRAM_LIMIT]


def parse_packages(output: str) -> list[dict[str, str]]:
    """The packages in the output of DPKG or RPM. Packages that were removed but left settings are not installed."""
    programs = []
    for line in output.splitlines():
        fields = line.split(FIELD)
        if len(fields) == 4 and fields[0] == "installed":
            vendor = fields[3].split("<")[0].strip()
            programs.append({"name": fields[1], "version": fields[2], "vendor": "" if vendor == "(none)" else vendor})
    return _ordered(programs)


def parse_registry(entries: Iterable[dict]) -> list[dict[str, str]]:
    """Programs from the values of uninstall entries; updates and hidden components are left out."""
    programs = []
    for entry in entries:
        name = str(entry.get("DisplayName") or "").strip()
        if name and not entry.get("SystemComponent") and not entry.get("ParentKeyName"):
            programs.append({
                "name": name, "version": str(entry.get("DisplayVersion") or ""), "vendor": str(entry.get("Publisher") or ""),
            })
    return _ordered(programs)


def read_bundles(folders: Iterable[Path]) -> list[dict[str, str]]:
    """Application bundles in the given folders and one level below them."""
    programs = []
    for folder in folders:
        for info in [*folder.glob("*.app/Contents/Info.plist"), *folder.glob("*/*.app/Contents/Info.plist")]:
            try:
                with info.open("rb") as handle:
                    data = plistlib.load(handle)
            except (OSError, ValueError, plistlib.InvalidFileException):
                data = {}
            except Exception:  # noqa: BLE001 - a damaged bundle raises errors of the XML parser
                data = {}
            identifier = str(data.get("CFBundleIdentifier") or "")
            programs.append({
                "name": info.parent.parent.stem,
                "version": str(data.get("CFBundleShortVersionString") or data.get("CFBundleVersion") or ""),
                # The reverse domain of the maker, which every bundle has; there is no field for its name.
                "vendor": ".".join(identifier.split(".")[:2]),
            })
    return _ordered(programs)


def _read_windows() -> list[dict[str, str]]:
    import winreg

    entries: list[dict] = []
    places = (
        (winreg.HKEY_LOCAL_MACHINE, UNINSTALL),  # type: ignore[attr-defined,unused-ignore]
        (winreg.HKEY_LOCAL_MACHINE, UNINSTALL_32),  # type: ignore[attr-defined,unused-ignore]
        (winreg.HKEY_CURRENT_USER, UNINSTALL),  # type: ignore[attr-defined,unused-ignore]
    )
    for root, path in places:
        try:
            parent = winreg.OpenKey(root, path)  # type: ignore[attr-defined,unused-ignore]
        except OSError:
            continue
        with parent:
            for index in range(winreg.QueryInfoKey(parent)[0]):  # type: ignore[attr-defined,unused-ignore]
                entry = {}
                try:
                    with winreg.OpenKey(parent, winreg.EnumKey(parent, index)) as key:  # type: ignore[attr-defined,unused-ignore]
                        for name in ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName"):
                            try:
                                entry[name] = winreg.QueryValueEx(key, name)[0]  # type: ignore[attr-defined,unused-ignore]
                            except OSError:
                                continue
                except OSError:
                    continue
                entries.append(entry)
    return parse_registry(entries)


def collect_software() -> list[dict[str, str]] | None:
    """The installed programs, or None when this system has no register the agent can read."""
    if IS_WINDOWS:
        return _read_windows()
    if IS_MACOS:
        return read_bundles([Path("/Applications"), Path.home() / "Applications"])
    for command in (DPKG, RPM):
        output = run(command, timeout=60)
        if output:
            return parse_packages(output)
    return None
