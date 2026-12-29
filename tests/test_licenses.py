"""The licence texts shipped with the panel must match the packages it is built from."""

import json
import tomllib
from pathlib import Path

from tools.build_licenses import bundled_packages

ROOT = Path(__file__).resolve().parent.parent


def test_every_bundled_package_has_its_licence_in_the_build():
    lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    text = (ROOT / "web" / "public" / "licenses.txt").read_text(encoding="utf-8")
    packages = bundled_packages(lock)
    assert {"react", "react-dom", "lucide-react", "@fontsource/ibm-plex-sans"} <= {name for name, _, _ in packages}
    for name, version, license_id in packages:
        assert f"\n{name} {version}\n({license_id})\n" in text, f"{name} {version}: python tools/build_licenses.py"
    assert "The MITRE Corporation" in text
    assert (ROOT / "web" / "dist" / "licenses.txt").read_text(encoding="utf-8") == text


def test_notices_name_every_bundled_package():
    lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    for name, _, _ in bundled_packages(lock):
        assert (name if not name.startswith("@fontsource/") else "@fontsource") in notices, name


def test_licence_and_version_are_declared_the_same_everywhere():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    package = json.loads((ROOT / "web" / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    assert project["license"] == package["license"] == lock["packages"][""]["license"] == "MIT"
    versions = {project["version"], package["version"], lock["version"]}
    for module in ("server/app", "agent/sentinel_agent"):
        source = (ROOT / module / "__init__.py").read_text(encoding="utf-8")
        versions.add(source.split('__version__ = "')[1].split('"')[0])
    assert len(versions) == 1, versions
