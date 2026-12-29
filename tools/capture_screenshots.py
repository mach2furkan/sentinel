"""Captures the screenshots used in the documentation from a running Sentinel installation.

Drives a headless Chrome over the DevTools protocol: signs in through the API, opens each
page of the panel and writes PNG files to docs/screenshots. Chrome or Chromium must be installed.

    python tools/capture_screenshots.py --url http://localhost:8000 --username admin --password PAROLA
"""

import argparse
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from websockets.sync.client import connect

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "screenshots"
TOKEN_KEY = "sentinel.token"
CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome", "chromium", "chromium-browser", "chrome",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
)


def find_chrome() -> str:
    for candidate in CHROME_CANDIDATES:
        path = candidate if Path(candidate).is_file() else shutil.which(candidate)
        if path:
            return path
    raise SystemExit("Chrome veya Chromium bulunamadı.")


def api(url: str, path: str, body: dict | None = None, token: str | None = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url + path, json.dumps(body).encode() if body is not None else None, headers)
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read())


class Browser:
    def __init__(self, width: int, height: int, port: int = 9333) -> None:
        self.profile = tempfile.mkdtemp(prefix="sentinel-chrome-")
        self.process = subprocess.Popen(  # noqa: S603 - fixed arguments
            [find_chrome(), "--headless=new", f"--remote-debugging-port={port}", f"--user-data-dir={self.profile}",
             f"--window-size={width},{height}", "--hide-scrollbars", "--force-device-scale-factor=2", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        target = None
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=2) as response:
                    target = next(item for item in json.loads(response.read()) if item["type"] == "page")
                break
            except (OSError, StopIteration):
                time.sleep(0.2)
        if target is None:
            self.close()
            raise SystemExit("Chrome başlatılamadı.")
        self.connection = connect(target["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024)
        self.socket = self.connection.__enter__()
        self.counter = 0
        self.call("Page.enable")

    def call(self, method: str, **params):
        self.counter += 1
        self.socket.send(json.dumps({"id": self.counter, "method": method, "params": params}))
        while True:
            message = json.loads(self.socket.recv())
            if message.get("id") == self.counter:
                return message.get("result", {})

    def open(self, url: str, wait: float) -> None:
        self.call("Page.navigate", url=url)
        time.sleep(wait)

    def evaluate(self, expression: str) -> None:
        self.call("Runtime.evaluate", expression=expression)

    def capture(self, path: Path) -> None:
        data = self.call("Page.captureScreenshot", format="png")["data"]
        path.write_bytes(base64.b64decode(data))
        print(f"Yazıldı: {path.relative_to(ROOT)}")

    def close(self) -> None:
        if getattr(self, "connection", None) is not None:
            self.connection.__exit__(None, None, None)
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
        shutil.rmtree(self.profile, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Belgelerde kullanılan ekran görüntülerini üretir.")
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", required=True)
    parser.add_argument("--extra", action="append", default=[], metavar="AD=ADRES",
                        help="Ek sayfa, örnek: grafana=http://localhost:3000/d/...")
    parser.add_argument("--grafana", metavar="ADRES", help="Grafana pano adresi; oturum açılarak yakalanır")
    parser.add_argument("--grafana-user", default="admin")
    parser.add_argument("--grafana-password", default="")
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--height", type=int, default=900)
    args = parser.parse_args()
    url = args.url.rstrip("/")

    token = api(url, "/api/auth/login", {"username": args.username, "password": args.password})["token"]
    hosts = api(url, "/api/hosts", token=token)
    if not hosts:
        raise SystemExit("Kayıtlı bilgisayar yok; önce python run.py ile ajanı çalıştırın.")
    busiest = max(hosts, key=lambda host: (host.get("open_alerts") or 0, host.get("risk_score") or 0))

    pages = [
        ("genel-durum", "/"), ("bilgisayarlar", "/hosts"), ("bilgisayar-ayrinti", f"/hosts/{busiest['id']}"),
        ("uyarilar", "/alerts"), ("olaylar", "/events"), ("tespit-kurallari", "/rules"), ("raporlar", "/reports"),
        ("ayarlar", "/settings"),
    ]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    browser = Browser(args.width, args.height)
    try:
        browser.open(url + "/", 1.5)
        browser.evaluate(f"localStorage.setItem({TOKEN_KEY!r}, {token!r})")
        for name, path in pages:
            browser.open(url + path, 3.0)
            browser.capture(OUTPUT / f"{name}.png")
        if args.grafana:
            origin = "/".join(args.grafana.split("/")[:3])
            credentials = json.dumps({"user": args.grafana_user, "password": args.grafana_password})
            browser.open(origin + "/login", 3.0)
            browser.evaluate(
                "fetch('/login', {method: 'POST', headers: {'Content-Type': 'application/json'}, "
                f"body: JSON.stringify({credentials})}})"
            )
            time.sleep(2.0)
            browser.open(args.grafana, 10.0)
            browser.capture(OUTPUT / "grafana.png")
        for item in args.extra:
            name, _, address = item.partition("=")
            browser.open(address, 8.0)
            browser.capture(OUTPUT / f"{name}.png")
    finally:
        browser.close()


if __name__ == "__main__":
    sys.exit(main())
