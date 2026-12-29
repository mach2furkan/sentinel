"""README'deki kurulumun çalıştığını denetler: python run.py komutunu başlatır ve bir kullanıcı gibi kullanır.

    python tools/smoke_run.py [--port 8123]

Panelin açıldığını, .env dosyasındaki hesapla girilebildiğini ve bu bilgisayarın ajanından veri geldiğini
doğrular, sonra sistemi Ctrl+C ile durdurur. Yalnızca standart kütüphaneyi kullanır.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from run import read_env  # noqa: E402


def call(url: str, body: dict | None = None, token: str = "") -> bytes:
    request = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def check(base: str, launcher: subprocess.Popen, seconds: int) -> None:
    deadline = time.monotonic() + seconds

    def wait(what: str, attempt):
        while True:
            if launcher.poll() is not None:
                raise SystemExit(f"HATA: run.py sonlandı (çıkış kodu {launcher.returncode})")
            try:
                if result := attempt():
                    print(f"TAMAM  {what}", flush=True)
                    return result
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise SystemExit(f"HATA: {what}: {seconds} saniyede gerçekleşmedi")
            time.sleep(1)

    wait("Sunucu yanıt veriyor", lambda: json.loads(call(f"{base}/api/health")).get("status") == "ok")
    wait("Panel sayfası açılıyor", lambda: b'<div id="root">' in call(base))
    env = read_env(ROOT / ".env")
    account = {"username": env["SENTINEL_ADMIN_USERNAME"], "password": env["SENTINEL_ADMIN_PASSWORD"]}
    token = wait(".env dosyasındaki hesapla giriş yapılıyor",
                 lambda: json.loads(call(f"{base}/api/auth/login", account)).get("token"))
    wait("Bu bilgisayarın ajanı veri gönderiyor",
         lambda: any(host["status"] != "offline" for host in json.loads(call(f"{base}/api/hosts", token=token))))


def main() -> int:
    parser = argparse.ArgumentParser(description="python run.py komutunu uçtan uca dener.")
    parser.add_argument("--port", type=int, default=8123)
    parser.add_argument("--seconds", type=int, default=180, help="Her şeyin hazır olması için tanınan süre")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    windows = os.name == "nt"
    launcher = subprocess.Popen(
        [sys.executable, str(ROOT / "run.py"), "--port", str(args.port)], cwd=ROOT,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,  # type: ignore[attr-defined]
    )
    try:
        check(f"http://127.0.0.1:{args.port}", launcher, args.seconds)
    finally:
        if launcher.poll() is None:
            launcher.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGINT)  # type: ignore[attr-defined]
        try:
            code = launcher.wait(timeout=60)
        except subprocess.TimeoutExpired:
            launcher.kill()
            raise SystemExit("HATA: run.py durdurulamadı") from None
    if code:
        raise SystemExit(f"HATA: run.py {code} koduyla kapandı")
    print("TAMAM  Sistem düzgün kapandı", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
