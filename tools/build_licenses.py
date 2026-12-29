"""Writes web/public/licenses.txt: the licence texts of everything compiled into the panel.

The build in web/dist contains code and fonts of other projects, whose licences require their text to
travel with every copy. The list comes from web/package-lock.json and the texts from the installed
packages, so nothing is typed by hand. Run after changing a panel dependency, then build the panel:

    cd web && npm ci && cd ..
    python tools/build_licenses.py
    cd web && npm run build
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
TARGET = WEB / "public" / "licenses.txt"
LINE = "=" * 78

ATTACK = """MITRE ATT&CK
(teknik ve taktik adları / technique and tactic names)

(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use
ATT&CK(R) for research, development, and commercial purposes. Any copy you make for such
purposes is authorized provided that you reproduce MITRE's copyright designation and this
license in any such copy.

https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"""


def bundled_packages(lock: dict) -> list[tuple[str, str, str]]:
    """Name, version and licence of every package that ends up in the build (type packages do not)."""
    found = []
    for path, entry in lock["packages"].items():
        name = path.rpartition("node_modules/")[2]
        if not path or entry.get("dev") or entry.get("optional") or name.startswith("@types/") or name == "csstype":
            continue
        found.append((name, entry["version"], entry["license"]))
    return sorted(found)


def license_text(name: str) -> str:
    folder = WEB / "node_modules" / name
    files = sorted(file for file in folder.glob("*") if file.name.lower().startswith(("licen", "notice", "copying")))
    if not files:
        raise SystemExit(f"Lisans dosyası bulunamadı: {folder} (önce web dizininde npm ci çalıştırın)")
    return "\n\n".join(file.read_text(encoding="utf-8").strip() for file in files)


def main() -> None:
    lock = json.loads((WEB / "package-lock.json").read_text(encoding="utf-8"))
    parts = ["SENTINEL\n\n" + (ROOT / "LICENSE").read_text(encoding="utf-8").strip()]
    parts += [f"{name} {version}\n({license_id})\n\n{license_text(name)}" for name, version, license_id in bundled_packages(lock)]
    parts.append(ATTACK)
    text = f"\n\n{LINE}\n".join(parts) + "\n"
    TARGET.write_text("\n".join(line.rstrip() for line in text.splitlines()) + "\n", encoding="utf-8")
    print(f"Yazıldı: {TARGET.relative_to(ROOT)} ({len(parts)} bölüm)")


if __name__ == "__main__":
    sys.exit(main())
