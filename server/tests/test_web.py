"""The API process can serve the built management panel (see app/web.py)."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.web import mount_web


def build_panel(directory):
    (directory / "assets").mkdir()
    (directory / "index.html").write_text("<html>panel</html>", encoding="utf-8")
    (directory / "favicon.svg").write_text("<svg/>", encoding="utf-8")
    (directory / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")


def test_panel_routes_fall_back_to_the_index_page(tmp_path):
    build_panel(tmp_path)
    app = FastAPI()
    assert mount_web(app, str(tmp_path)) is True
    client = TestClient(app)

    assert client.get("/").text == "<html>panel</html>"
    assert client.get("/hosts/abc").text == "<html>panel</html>"
    assert client.get("/favicon.svg").text == "<svg/>"
    assert client.get("/assets/app.js").text == "console.log(1)"


def test_unknown_api_paths_are_not_answered_with_the_panel(tmp_path):
    build_panel(tmp_path)
    app = FastAPI()
    mount_web(app, str(tmp_path))
    client = TestClient(app)

    assert client.get("/api/yok").status_code == 404
    assert client.get("/api").status_code == 404


def test_files_outside_the_panel_directory_are_never_served(tmp_path):
    panel = tmp_path / "panel"
    panel.mkdir()
    build_panel(panel)
    (tmp_path / "gizli.txt").write_text("gizli", encoding="utf-8")
    app = FastAPI()
    mount_web(app, str(panel))
    client = TestClient(app)

    for path in ("/..%2fgizli.txt", "/%2e%2e/gizli.txt", "/assets/..%2f..%2fgizli.txt"):
        assert "gizli" not in client.get(path).text.replace("<html>panel</html>", "")


def test_missing_build_leaves_the_application_untouched(tmp_path):
    app = FastAPI()
    assert mount_web(app, str(tmp_path / "yok")) is False
    assert TestClient(app).get("/").status_code == 404
