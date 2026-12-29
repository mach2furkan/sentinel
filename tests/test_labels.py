"""Every action the server writes to the audit log has a Turkish name in the panel."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def recorded_actions() -> set[str]:
    actions = set()
    for path in (ROOT / "server" / "app").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "audit.record" and len(node.args) > 2:
                names = (str(part.value) for part in ast.walk(node.args[2]) if isinstance(part, ast.Constant))
                actions |= {name for name in names if not name.endswith((".", "_"))}
    return actions


def test_every_recorded_action_has_a_name_in_the_panel():
    source = (ROOT / "web" / "src" / "pages" / "Settings.tsx").read_text(encoding="utf-8")
    labels = source.split("ACTION_LABEL: Record<string, string> = {")[1].split("\n};")[0]
    actions = recorded_actions()
    assert {"auth.login", "auth.session_end", "case.merge"} <= actions
    assert not sorted(action for action in actions if f'"{action}":' not in labels)
