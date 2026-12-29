"""The software inventory: interpretation of the register of every platform, and the real reading of this one."""

import plistlib

import pytest

from sentinel_agent import agent as agent_module
from sentinel_agent.collectors import software
from sentinel_agent.collectors.software import FIELD, collect_software, parse_packages, parse_registry, read_bundles


def test_packages_of_linux():
    lines = [
        ["installed", "openssl", "3.0.13-1", "Debian OpenSSL Team <team@example.org>"],
        ["config-files", "eski-paket", "1.0", "Biri <biri@example.org>"],
        ["installed", "bash", "5.2-3", "(none)"],
        ["installed", "bash", "5.2-3", "(none)"],
        ["bozuk satır"],
    ]
    found = parse_packages("\n".join(FIELD.join(line) for line in lines))
    assert found == [
        {"name": "bash", "version": "5.2-3", "vendor": ""},
        {"name": "openssl", "version": "3.0.13-1", "vendor": "Debian OpenSSL Team"},
    ]


def test_registry_of_windows_leaves_out_components_and_updates():
    found = parse_registry([
        {"DisplayName": "7-Zip 24.08 (x64)", "DisplayVersion": "24.08", "Publisher": "Igor Pavlov"},
        {"DisplayName": "Gizli bileşen", "SystemComponent": 1},
        {"DisplayName": "Güncelleme KB1", "ParentKeyName": "Office"},
        {"DisplayVersion": "1"},
        {"DisplayName": "Adsız sürüm"},
    ])
    assert [item["name"] for item in found] == ["7-Zip 24.08 (x64)", "Adsız sürüm"]
    assert found[1] == {"name": "Adsız sürüm", "version": "", "vendor": ""}


def test_bundles_of_macos(tmp_path):
    def bundle(path, content):
        folder = tmp_path / path / "Contents"
        folder.mkdir(parents=True)
        (folder / "Info.plist").write_bytes(content)

    bundle("Zed.app", plistlib.dumps({"CFBundleShortVersionString": "1.2", "CFBundleIdentifier": "dev.zed.Zed"}))
    bundle("Utilities/Terminal.app", plistlib.dumps({"CFBundleVersion": "455"}))
    bundle("Bozuk.app", b"<plist")
    assert read_bundles([tmp_path, tmp_path / "yok"]) == [
        {"name": "Bozuk", "version": "", "vendor": ""},
        {"name": "Terminal", "version": "455", "vendor": ""},
        {"name": "Zed", "version": "1.2", "vendor": "dev.zed"},
    ]


def test_a_system_without_a_register_is_unknown(monkeypatch):
    monkeypatch.setattr(software, "IS_WINDOWS", False)
    monkeypatch.setattr(software, "IS_MACOS", False)
    monkeypatch.setattr(software, "run", lambda command, timeout: None)
    assert collect_software() is None
    monkeypatch.setattr(software, "run", lambda command, timeout: FIELD.join(["installed", "a", "1", ""]) if command[0] == "rpm" else None)
    assert collect_software() == [{"name": "a", "version": "1", "vendor": ""}]


def test_software_of_this_computer():
    found = collect_software()
    if found is None:
        pytest.skip("Bu sistemde okunabilen bir yazılım kaydı yok")
    assert found and all(item["name"] and set(item) == {"name", "version", "vendor"} for item in found)


def test_the_agent_reports_the_list_and_notes_when_it_is_unknown(tmp_path, monkeypatch):
    agent = agent_module.Agent(agent_module.Config(server_url="http://sunucu", data_dir=tmp_path))
    programs = [{"name": "a", "version": "1", "vendor": ""}]
    monkeypatch.setattr(agent_module, "collect_software", lambda: programs)
    agent._run_collector("software", agent._collect_software)
    assert agent.pending["software"] == programs and agent.health["software"]["ok"]
    # An undelivered report puts the list back, because the next one is only read much later.
    payload, events = agent._build_payload()
    assert "software" not in agent.pending
    agent._restore(payload, events)
    assert agent.pending["software"] == programs

    agent.pending.clear()
    monkeypatch.setattr(agent_module, "collect_software", lambda: None)
    agent._run_collector("software", agent._collect_software)
    assert "software" not in agent.pending and agent.health["software"]["ok"], "an unknown register is not a failure"
