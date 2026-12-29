"""Sentinel ana çalıştırma betiği.

Depo klonlandıktan ve bağımlılıklar kurulduktan sonra sistemi tek komutla ayağa kaldırır:

    python run.py              Sunucu, web paneli ve bu bilgisayarı izleyen ajan
    python run.py --check      Kurulum ön koşullarını denetler, hiçbir şey başlatmaz
    python run.py --backup [DOSYA]   Veritabanının tamamını tek dosyaya yedekler
    python run.py --restore DOSYA    Yedeği geri yükler (veritabanındaki her şeyin yerine geçer)
    python run.py --docker     Elasticsearch, Kibana ve Grafana dahil tüm bileşenler (Docker Compose)

Yerel kipte PostgreSQL şu sırayla aranır: SENTINEL_DATABASE_URL değişkeni, bu
bilgisayardaki PostgreSQL servisi, daha önce oluşturulmuş Docker kapsayıcısı, pip ile
kurulan gömülü PostgreSQL, yeni bir Docker kapsayıcısı. Bu nedenle ayrıca veritabanı
kurmak gerekmez. Tüm yollar bu dosyanın bulunduğu dizine göre çözülür.
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import getpass
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"
STATE_DIR = ROOT / ".sentinel"
LOG_DIR = STATE_DIR / "logs"
WEB_DIR = ROOT / "web"
WEB_DIST = WEB_DIR / "dist"

PLACEHOLDER = "degistirin-"
MINIMUM_PYTHON = (3, 11)

POSTGRES_IMAGE = "postgres:16-alpine"
POSTGRES_CONTAINER = "sentinel-local-postgres"
POSTGRES_PORT = 54329
EMBEDDED_PORT = 54330
MINIMUM_POSTGRES = 14
DOCKER_PANEL_URL = "http://localhost:8080"


class SetupError(Exception):
    """A precondition is missing; the message tells the operator how to fix it."""


def info(message: str) -> None:
    print(f"[sentinel] {message}", flush=True)


# Environment file ------------------------------------------------------------


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def add_missing_secrets() -> None:
    """Append secrets that a newer .env.example introduced to an existing .env, with random values.

    Only keys whose example value is a placeholder are added: they are secrets the launcher can generate.
    Ordinary settings keep their built-in defaults, and nothing already in the file is changed.
    """
    if not ENV_EXAMPLE.is_file():
        return
    present = read_env(ENV_FILE)
    missing = [
        key for key, value in read_env(ENV_EXAMPLE).items() if value.startswith(PLACEHOLDER) and key not in present
    ]
    if not missing:
        return
    with ENV_FILE.open("a", encoding="utf-8") as handle:
        handle.write("\n# run.py tarafindan eklendi\n")
        for key in missing:
            handle.write(f"{key}={secrets.token_urlsafe(24)}\n")
    info(".env dosyasına yeni gizli değerler eklendi: " + ", ".join(missing))


def fill_placeholders(text: str) -> tuple[str, list[str]]:
    """The text of an environment file with a random value in place of every example secret, and the changed keys."""
    lines, changed = [], []
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and not line.lstrip().startswith("#") and value.strip().strip("\"'").startswith(PLACEHOLDER):
            line = f"{key}={secrets.token_urlsafe(24)}"
            changed.append(key.strip())
        lines.append(line)
    return "\n".join(lines) + "\n", changed


def ensure_env() -> dict[str, str]:
    """Create .env from .env.example on first run, replacing every placeholder with a random value."""
    if not ENV_FILE.exists():
        if not ENV_EXAMPLE.is_file():
            raise SetupError(".env.example dosyası bulunamadı. Depo eksik klonlanmış olabilir.")
        ENV_FILE.write_text(fill_placeholders(ENV_EXAMPLE.read_text(encoding="utf-8"))[0], encoding="utf-8")
        info(".env dosyası .env.example üzerinden oluşturuldu; gizli değerler rastgele üretildi.")
    else:
        # A file copied by hand (cp .env.example .env) still holds the example secrets; they are never used as they are.
        text, changed = fill_placeholders(ENV_FILE.read_text(encoding="utf-8"))
        if changed:
            ENV_FILE.write_text(text, encoding="utf-8")
            info(".env dosyasındaki örnek değerlerin yerine rastgele gizli değerler yazıldı: " + ", ".join(changed))
        add_missing_secrets()

    values = read_env(ENV_FILE)
    # Variables already set in the shell take precedence over the file.
    for key in list(values):
        if os.environ.get(key):
            values[key] = os.environ[key]
    if os.environ.get("SENTINEL_DATABASE_URL"):
        values["SENTINEL_DATABASE_URL"] = os.environ["SENTINEL_DATABASE_URL"]
    return values


# PostgreSQL ------------------------------------------------------------------


async def _probe_database(url: str) -> None:
    """Connect to the database named by a SQLAlchemy URL, creating the database when it is missing."""
    import asyncpg
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    # A server reached through a socket is named in the query of the address.
    host = parsed.host or parsed.query.get("host")
    options = {"host": host, "port": parsed.port, "user": parsed.username, "password": parsed.password}
    options = {key: value for key, value in options.items() if value is not None}
    try:
        connection = await asyncpg.connect(database=parsed.database, timeout=5, **options)
    except asyncpg.InvalidCatalogNameError:
        admin = await asyncpg.connect(database="postgres", timeout=5, **options)
        try:
            await admin.execute(f'CREATE DATABASE "{parsed.database}"')
        finally:
            await admin.close()
        connection = await asyncpg.connect(database=parsed.database, timeout=5, **options)
    version = connection.get_server_version().major
    await connection.close()
    if version < MINIMUM_POSTGRES:
        raise RuntimeError(f"PostgreSQL {version} çok eski, en az {MINIMUM_POSTGRES} gerekli")


def database_error(url: str) -> str | None:
    """None when the database accepts connections, otherwise a one line reason."""
    try:
        asyncio.run(_probe_database(url))
    except Exception as exc:  # noqa: BLE001 - every failure is reported the same way
        return f"{type(exc).__name__}: {exc}".strip().splitlines()[0]
    return None


def embedded_programs() -> Path | None:
    """The directory of the PostgreSQL programs the pixeltable-pgserver package brings, if it is installed."""
    import importlib.util

    spec = importlib.util.find_spec("pixeltable_pgserver")
    if spec is None or spec.origin is None:
        return None
    programs = Path(spec.origin).parent / "pginstall" / "bin"
    return programs if programs.is_dir() else None


class EmbeddedPostgres:
    """A PostgreSQL server that needs no installation: its programs come with pip, its data stays in one directory.

    It listens on this computer only and asks for a random password kept beside the data.
    """

    def __init__(self, directory: Path) -> None:
        self.data = directory / "postgres"
        self.key = directory / "postgres.key"
        self.log = directory / "logs" / "postgres.log"
        self.programs = embedded_programs()
        self.started = False

    def _run(self, program: str, *arguments: str, output: Path | None = None) -> int:
        assert self.programs is not None
        # The server inherits the output of pg_ctl and keeps it open: a pipe would never end, a file does no harm.
        flags = {"creationflags": 0x08000200} if os.name == "nt" else {}  # own process group, no console window
        with open(output or os.devnull, "ab") as handle:
            return subprocess.run(  # noqa: S603 - fixed program, own arguments
                [str(self.programs / program), *arguments], stdin=subprocess.DEVNULL, stdout=handle,
                stderr=subprocess.STDOUT, timeout=180, check=False, **flags,  # type: ignore[call-overload]
            ).returncode

    def _create(self) -> None:
        if not self.key.is_file():
            descriptor = os.open(self.key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(secrets.token_urlsafe(24))
        # Created under another name first: an interrupted attempt leaves nothing that looks complete.
        fresh = self.data.with_name("postgres.yeni")
        shutil.rmtree(fresh, ignore_errors=True)
        # The locale is fixed because initdb refuses names such as "Turkish_Türkiye.1254" of a Turkish Windows.
        code = self._run("initdb", "-D", str(fresh), "-U", "sentinel", "--auth=scram-sha-256", f"--pwfile={self.key}",
                         "--encoding=UTF8", "--locale=C", output=self.log)
        if code:
            raise SetupError(f"Gömülü PostgreSQL hazırlanamadı. Günlük: {self.log}")
        with (fresh / "postgresql.conf").open("a", encoding="utf-8") as handle:
            handle.write("\n# Sentinel\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n")
        fresh.rename(self.data)

    def _port(self) -> int | None:
        """The port of the server that is running on this directory, or None."""
        if self._run("pg_ctl", "-D", str(self.data), "status"):
            return None
        try:
            return int((self.data / "postmaster.pid").read_text(encoding="utf-8", errors="replace").splitlines()[3])
        except (OSError, IndexError, ValueError):
            return None

    def start(self, database: str = "sentinel") -> str:
        """Start the server unless it is running. Returns the address of the database."""
        if self.programs is None:
            raise SetupError("Gömülü PostgreSQL kurulu değil: pip install -r requirements.txt")
        self.log.parent.mkdir(parents=True, exist_ok=True)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return self._start_as_root(database)
        if not self.data.is_dir():
            info("Gömülü PostgreSQL hazırlanıyor (yalnızca ilk çalıştırmada).")
            self._create()
        port = self._port()
        if port is None:
            port = EMBEDDED_PORT
            while port_in_use("127.0.0.1", port):
                port += 1
            if self._run("pg_ctl", "-D", str(self.data), "-w", "-t", "120", "-s", "-o", f"-p {port}", "start", output=self.log):
                raise SetupError(f"Gömülü PostgreSQL başlatılamadı. Günlük: {self.log}")
            self.started = True
            atexit.register(self.stop)
        password = self.key.read_text(encoding="ascii").strip()
        return f"postgresql+asyncpg://sentinel:{quote(password, safe='')}@127.0.0.1:{port}/{database}"

    def _start_as_root(self, database: str) -> str:
        """PostgreSQL refuses to run as root, as in a plain container. The package then uses an account of its own."""
        from pixeltable_pgserver import get_server

        self.data.mkdir(parents=True, exist_ok=True)
        return get_server(self.data).get_uri(database=database, driver="asyncpg")

    def stop(self) -> None:
        if self.started:
            self.started = False
            self._run("pg_ctl", "-D", str(self.data), "-w", "-m", "fast", "stop")


def tool_database(variable: str, database: str) -> str:
    """The database of the tests and experiments: the one named by a variable, the local service or an embedded one.

    They empty their database, so the embedded server is a different one from the server of the application.
    Each has its own, so tests and experiments can run at the same time.
    """
    configured = os.environ.get(variable)
    if configured:
        return configured
    local = f"postgresql+asyncpg://localhost:5432/{database}"
    if embedded_programs() is None or database_error(local) is None:
        return local
    return EmbeddedPostgres(STATE_DIR / "deneme" / database).start(database)


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def compose_command() -> list[str]:
    """The Docker Compose invocation available on this machine: the plugin or the standalone program."""
    try:
        plugin = subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        plugin = None
    if plugin is not None and plugin.returncode == 0:
        return ["docker", "compose"]
    standalone = shutil.which("docker-compose")
    if standalone:
        return [standalone]
    raise SetupError(
        "Docker Compose bulunamadı. Docker Desktop ile birlikte gelir; diğer kurulumlarda 'docker compose' "
        "eklentisini kurun veya yerel kipi kullanın: python run.py"
    )


def docker_postgres_exists() -> bool:
    return bool(subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name=^{POSTGRES_CONTAINER}$", "--format", "{{.Names}}"],
        capture_output=True, text=True, check=False,
    ).stdout.strip())


def start_docker_postgres(password: str) -> str:
    url = f"postgresql+asyncpg://sentinel:{quote(password, safe='')}@127.0.0.1:{POSTGRES_PORT}/sentinel"
    if docker_postgres_exists():
        subprocess.run(["docker", "start", POSTGRES_CONTAINER], capture_output=True, check=True)
    else:
        info(f"Docker üzerinde PostgreSQL başlatılıyor ({POSTGRES_IMAGE}, port {POSTGRES_PORT}).")
        subprocess.run(
            [
                "docker", "run", "-d", "--name", POSTGRES_CONTAINER,
                "-e", "POSTGRES_DB=sentinel", "-e", "POSTGRES_USER=sentinel", "-e", f"POSTGRES_PASSWORD={password}",
                "-p", f"127.0.0.1:{POSTGRES_PORT}:5432",
                "-v", f"{POSTGRES_CONTAINER}:/var/lib/postgresql/data",
                POSTGRES_IMAGE,
            ],
            check=True,
        )
    reason = None
    for _ in range(60):
        reason = database_error(url)
        if reason is None:
            return url
        time.sleep(1)
    raise SetupError(
        f"Docker üzerindeki PostgreSQL kapsayıcısına bağlanılamadı ({reason}). Kapsayıcı farklı bir parolayla "
        f"oluşturulmuş olabilir; şu komutlarla kaldırıp yeniden deneyin:\n"
        f"    docker rm -f {POSTGRES_CONTAINER}\n    docker volume rm {POSTGRES_CONTAINER}"
    )


def resolve_database(env: dict[str, str]) -> str:
    try:
        import asyncpg  # noqa: F401
        import sqlalchemy  # noqa: F401
    except ImportError as exc:
        raise SetupError(
            f"Python bağımlılıkları kurulu değil ({exc.name}). Önce şu komutu çalıştırın:\n"
            "    pip install -r requirements.txt"
        ) from exc

    configured = env.get("SENTINEL_DATABASE_URL")
    if configured:
        reason = database_error(configured)
        if reason:
            raise SetupError(f"SENTINEL_DATABASE_URL ile belirtilen veritabanına bağlanılamadı: {reason}")
        info("PostgreSQL: SENTINEL_DATABASE_URL ile belirtilen veritabanı kullanılıyor.")
        return configured

    local = f"postgresql+asyncpg://{quote(getpass.getuser(), safe='')}@localhost:5432/sentinel"
    local_reason = database_error(local)
    if local_reason is None:
        info("PostgreSQL: bu bilgisayardaki servis kullanılıyor (localhost:5432, veritabanı: sentinel).")
        return local

    # A container of an earlier run holds data, so it stays in use.
    docker = docker_available()
    embedded_reason = "kurulu değil"
    if not (docker and docker_postgres_exists()) and embedded_programs() is not None:
        try:
            url = EmbeddedPostgres(STATE_DIR).start()
            embedded_reason = database_error(url) or ""
            if not embedded_reason:
                info("PostgreSQL: pip ile kurulan gömülü sunucu kullanılıyor (veriler: .sentinel/postgres).")
                return url
        except (SetupError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            embedded_reason = str(exc)
        info(f"Gömülü PostgreSQL kullanılamadı: {embedded_reason}")

    if docker:
        url = start_docker_postgres(env.get("POSTGRES_PASSWORD") or "sentinel")
        info(f"PostgreSQL: Docker kapsayıcısı kullanılıyor ({POSTGRES_CONTAINER}).")
        return url

    raise SetupError(
        "PostgreSQL bulunamadı. Bağımlılıkları yeniden kurun (pip install -r requirements.txt) veya:\n"
        "  1. Docker Desktop'ı kurup başlatın; betik PostgreSQL'i kendisi çalıştırır.\n"
        "  2. PostgreSQL 14 veya üzerini kurun ve bağlantı adresini .env dosyasına ekleyin:\n"
        "     SENTINEL_DATABASE_URL=postgresql+asyncpg://KULLANICI:PAROLA@localhost:5432/sentinel\n"
        f"Yerel servis denemesinin sonucu: {local_reason}\nGömülü PostgreSQL: {embedded_reason}"
    )


# Web panel -------------------------------------------------------------------


def ensure_web(rebuild: bool) -> bool:
    """Make sure the built panel exists. Returns False when it is missing and cannot be built."""
    index = WEB_DIST / "index.html"
    if index.is_file() and not rebuild:
        return True
    npm = shutil.which("npm")
    if not npm:
        if index.is_file():
            info("npm bulunamadı; depodaki hazır web paneli kullanılıyor.")
            return True
        info("Web paneli derlenmemiş ve Node.js kurulu değil; yalnızca API sunulacak.")
        return False
    info("Web paneli derleniyor (npm ci, npm run build).")
    for command in (["ci"], ["run", "build"]):
        result = subprocess.run([npm, *command], cwd=WEB_DIR, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise SetupError("Web paneli derlenemedi:\n" + (result.stdout + result.stderr)[-2000:])
    return index.is_file()


# Processes -------------------------------------------------------------------


class Supervisor:
    """Starts the child processes, keeps their output in log files and stops them together."""

    def __init__(self) -> None:
        self.children: list[tuple[str, subprocess.Popen, Path]] = []

    def start(self, name: str, command: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.Popen:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        log_path = LOG_DIR / f"{name}.log"
        handle = log_path.open("w", encoding="utf-8")
        process = subprocess.Popen(  # noqa: S603 - commands are built from fixed arguments
            command, cwd=cwd, env={**os.environ, "PYTHONUTF8": "1", **(env or {})},
            stdout=handle, stderr=subprocess.STDOUT,
        )
        handle.close()
        self.children.append((name, process, log_path))
        return process

    def tail(self, name: str, lines: int = 25) -> str:
        for child, _, path in self.children:
            if child == name and path.is_file():
                return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
        return ""

    def watch(self, required: str | None) -> None:
        """Block until interrupted. Returns early when the required process exits."""
        reported: set[str] = set()
        while True:
            time.sleep(1)
            for name, process, path in self.children:
                if process.poll() is None or name in reported:
                    continue
                reported.add(name)
                info(f"{name} süreci sonlandı (çıkış kodu {process.returncode}). Günlük: {path.relative_to(ROOT)}")
                if name == required:
                    return

    def stop(self) -> None:
        for _, process, _ in reversed(self.children):
            if process.poll() is None:
                process.terminate()
        deadline = time.monotonic() + 10
        for _, process, _ in self.children:
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()


def port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1" if host == "0.0.0.0" else host, port)) == 0


def wait_for_health(url: str, seconds: int, process: subprocess.Popen | None = None) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=3) as response:
                if json.loads(response.read()).get("status") == "ok":
                    return True
        except (OSError, ValueError, urllib.error.URLError):
            pass
        time.sleep(1)
    return False


def start_agent(supervisor: Supervisor, url: str, key: str, with_agent: bool) -> None:
    """The panel shows what real agents report; the launcher starts one for this computer."""
    if with_agent:
        supervisor.start(
            "ajan",
            [sys.executable, "-m", "sentinel_agent", "--server", url, "--enrollment-key", key,
             "--data-dir", str(STATE_DIR / "agent")],
            cwd=ROOT / "agent",
        )
        info("Bu bilgisayarı izleyen ajan başlatıldı.")


def print_summary(rows: list[tuple[str, str]]) -> None:
    width = max(len(label) for label, _ in rows)
    print()
    for label, value in rows:
        print(f"  {label.ljust(width)}  {value}")
    print()
    print("  Durdurmak için Ctrl+C tuşlarına basın.")
    print(flush=True)


# Modes -----------------------------------------------------------------------


def run_local(args: argparse.Namespace, env: dict[str, str], supervisor: Supervisor) -> int:
    if port_in_use(args.host, args.port):
        raise SetupError(f"{args.port} numaralı port kullanımda. Farklı bir port için: python run.py --port 8001")

    database_url = resolve_database(env)
    has_panel = ensure_web(args.rebuild_web)

    server_env = {key: value for key, value in env.items() if key.startswith("SENTINEL_")}
    server_env["SENTINEL_DATABASE_URL"] = database_url
    server_env["SENTINEL_BACKUP_DIR"] = server_env.get("SENTINEL_BACKUP_DIR") or str(STATE_DIR / "yedekler")
    server_env["SENTINEL_WEB_DIR"] = str(WEB_DIST) if has_panel else ""
    # Kibana and Grafana only exist in the Docker Compose stack.
    for key in ("SENTINEL_ELASTICSEARCH_URL", "SENTINEL_KIBANA_URL", "SENTINEL_GRAFANA_URL"):
        server_env[key] = os.environ.get(key, "")

    url = f"http://127.0.0.1:{args.port}"
    server = supervisor.start(
        "sunucu",
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", args.host, "--port", str(args.port)],
        cwd=ROOT / "server", env=server_env,
    )
    info("Sunucu başlatılıyor.")
    if not wait_for_health(url, 60, server):
        raise SetupError("Sunucu başlatılamadı. Son günlük satırları:\n" + supervisor.tail("sunucu"))

    start_agent(supervisor, url, env.get("SENTINEL_ENROLLMENT_KEY", ""), not args.no_agent)
    print_summary([
        ("Yönetim paneli", f"http://localhost:{args.port}" if has_panel else "derlenmedi (Node.js gerekli)"),
        ("API belgeleri", f"http://localhost:{args.port}/api/docs"),
        ("Kullanıcı adı", env.get("SENTINEL_ADMIN_USERNAME", "admin")),
        ("Parola", env.get("SENTINEL_ADMIN_PASSWORD", "admin") + "   (.env, ilk kurulumda geçerlidir)"),
        ("Günlük dosyaları", str(LOG_DIR.relative_to(ROOT))),
    ])
    supervisor.watch(required="sunucu")
    return 1


def run_archive(args: argparse.Namespace, env: dict[str, str]) -> int:
    """Back the database up into one file, or replace its contents with a backup (see server/app/archive.py)."""
    if args.docker:
        raise SetupError(
            "Docker kipinde yedek kapsayıcının içinden alınır:\n"
            "    docker compose exec server python -m app.archive backup /tmp/sentinel.zip\n"
            "    docker compose cp server:/tmp/sentinel.zip ."
        )
    restoring = args.restore is not None
    if restoring:
        path = Path(args.restore).expanduser().resolve()
        if not path.is_file():
            raise SetupError(f"Yedek dosyası bulunamadı: {path}")
    else:
        name = args.backup or str(STATE_DIR / "backups" / time.strftime("sentinel-%Y%m%d-%H%M%S.zip"))
        path = Path(name).expanduser().resolve()
    child = {**os.environ, "SENTINEL_DATABASE_URL": resolve_database(env)}
    command = [sys.executable, "-m", "app.archive"]
    if restoring:
        if subprocess.run([*command, "check", str(path)], cwd=ROOT / "server", env=child, check=False).returncode:
            return 1
        if not args.yes:
            info("Geri yükleme, veritabanındaki bütün kayıtları siler ve yerine yedektekileri koyar.")
            try:
                answer = input("Devam etmek için 'evet' yazın: ")
            except EOFError:
                answer = ""
            if answer.strip().lower() != "evet":
                info("Geri yükleme yapılmadı.")
                return 1
        return subprocess.run([*command, "restore", str(path), "--yes"], cwd=ROOT / "server", env=child, check=False).returncode
    return subprocess.run([*command, "backup", str(path)], cwd=ROOT / "server", env=child, check=False).returncode


def run_docker(args: argparse.Namespace, env: dict[str, str], supervisor: Supervisor) -> int:
    if not docker_available():
        raise SetupError("Docker çalışmıyor. Docker Desktop'ı başlatın veya yerel kipi kullanın: python run.py")
    compose = compose_command()
    info("Docker Compose ile tüm bileşenler başlatılıyor. İlk çalıştırma birkaç dakika sürebilir.")
    result = subprocess.run([*compose, "up", "-d", "--build"], cwd=ROOT, check=False)
    if result.returncode != 0:
        raise SetupError("Docker Compose komutu başarısız oldu. Çıktıyı yukarıda inceleyin.")
    if not wait_for_health(DOCKER_PANEL_URL, 300):
        raise SetupError("Sunucu beklenen sürede yanıt vermedi. İnceleme için: docker compose logs server")

    start_agent(supervisor, DOCKER_PANEL_URL, env.get("SENTINEL_ENROLLMENT_KEY", ""), not args.no_agent)
    print_summary([
        ("Yönetim paneli", DOCKER_PANEL_URL),
        ("Kibana", env.get("SENTINEL_KIBANA_URL", "http://localhost:5601")),
        ("Grafana", env.get("SENTINEL_GRAFANA_URL", "http://localhost:3000") + "   (admin / GRAFANA_ADMIN_PASSWORD)"),
        ("Kullanıcı adı", env.get("SENTINEL_ADMIN_USERNAME", "admin")),
        ("Parola", env.get("SENTINEL_ADMIN_PASSWORD", "") + "   (.env, ilk kurulumda geçerlidir)"),
        ("Servisleri kapatma", " ".join(["docker", "compose"] if compose[0] == "docker" else ["docker-compose"]) + " down"),
    ])
    if supervisor.children:
        supervisor.watch(required=None)
    return 0


REQUIRED_MODULES = ("fastapi", "uvicorn", "sqlalchemy", "asyncpg", "pydantic_settings", "httpx", "jwt", "bcrypt", "psutil")


def check_items(args: argparse.Namespace) -> list[tuple[str, str, str]]:
    """(name, state, note) of every prerequisite. state is "ok", "warn" (optional part missing) or "fail"."""
    import importlib.util

    items: list[tuple[str, str, str]] = []
    version = sys.version.split()[0]
    items.append(("Python sürümü", "ok" if sys.version_info >= MINIMUM_PYTHON else "fail",
                  f"{version} (en az {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]})"))

    missing = [name for name in REQUIRED_MODULES if importlib.util.find_spec(name) is None]
    items.append(("Python bağımlılıkları", "fail" if missing else "ok",
                  "eksik: " + ", ".join(missing) + " (pip install -r requirements.txt)" if missing else "kurulu"))

    if ENV_FILE.exists():
        unresolved = [key for key, value in read_env(ENV_FILE).items() if value.startswith(PLACEHOLDER)]
        items.append((".env dosyası", "ok",
                      "örnek gizli değerler ilk çalıştırmada rastgele değerlerle değiştirilecek" if unresolved else "hazır"))
    else:
        items.append((".env dosyası", "ok" if ENV_EXAMPLE.exists() else "fail",
                      "ilk çalıştırmada rastgele gizli değerlerle oluşturulacak" if ENV_EXAMPLE.exists() else ".env.example bulunamadı"))

    docker = docker_available()
    database = "fail", "bağımlılıklar kurulmadan denetlenemez"
    if not missing:
        env = {**read_env(ENV_FILE), **{k: v for k, v in os.environ.items() if k.startswith("SENTINEL_")}}
        configured = env.get("SENTINEL_DATABASE_URL")
        local = f"postgresql+asyncpg://{quote(getpass.getuser(), safe='')}@localhost:5432/postgres"
        if configured:
            reason = database_error(configured)
            database = ("fail", f"SENTINEL_DATABASE_URL: {reason}") if reason else ("ok", "SENTINEL_DATABASE_URL ile erişiliyor")
        elif database_error(local) is None:
            database = "ok", "bu bilgisayardaki PostgreSQL servisi kullanılacak"
        elif docker and docker_postgres_exists():
            database = "ok", "önceki Docker kapsayıcısı kullanılacak"
        elif embedded_programs() is not None:
            database = "ok", "kurulu servis yok; pip ile gelen gömülü PostgreSQL kullanılacak"
        elif docker:
            database = "ok", "Docker üzerinde kendiliğinden başlatılacak"
        else:
            database = "fail", "PostgreSQL servisi de Docker da bulunamadı"
    items.append(("PostgreSQL", *database))

    items.append(("Web paneli", "ok" if (WEB_DIST / "index.html").is_file() else "warn",
                  "derlenmiş" if (WEB_DIST / "index.html").is_file() else "derlenmemiş; Node.js yoksa yalnızca API çalışır"))
    items.append((f"Port {args.port}", "fail" if port_in_use(args.host, args.port) else "ok",
                  "kullanımda; --port ile başka bir port seçin" if port_in_use(args.host, args.port) else "boş"))

    compose = None
    if docker:
        try:
            compose = " ".join(compose_command())
        except SetupError:
            compose = None
    items.append(("Docker (isteğe bağlı)", "ok" if docker and compose else "warn",
                  f"çalışıyor, {compose}" if docker and compose
                  else "çalışıyor, Compose yok; --docker kipi kullanılamaz" if docker
                  else "çalışmıyor; Kibana ve Grafana için gereklidir"))
    return items


def run_check(args: argparse.Namespace) -> int:
    items = check_items(args)
    labels = {"ok": "TAMAM", "warn": "UYARI", "fail": "HATA"}
    width = max(len(name) for name, _, _ in items)
    print()
    for name, state, note in items:
        print(f"  {labels[state]:<6} {name.ljust(width)}  {note}")
    failed = [name for name, state, _ in items if state == "fail"]
    print()
    print("  Sistem çalıştırılabilir: python run.py" if not failed else "  Giderilmesi gerekenler: " + ", ".join(failed))
    print()
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel sistemini başlatır.")
    parser.add_argument("--docker", action="store_true", help="Tüm bileşenleri Docker Compose ile çalıştırır")
    parser.add_argument("--check", action="store_true", help="Ön koşulları denetler ve çıkar")
    parser.add_argument("--no-agent", action="store_true", help="Bu bilgisayarı izleyen ajanı başlatmaz")
    parser.add_argument("--host", default="127.0.0.1", help="Sunucunun dinleyeceği adres (ağdaki ajanlar için 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Yerel kipte sunucu portu (varsayılan 8000)")
    parser.add_argument("--rebuild-web", action="store_true", help="Web panelini yeniden derler (Node.js gerekir)")
    archive = parser.add_mutually_exclusive_group()
    archive.add_argument("--backup", nargs="?", const="", metavar="DOSYA", help="Veritabanını tek dosyaya yedekler ve çıkar")
    archive.add_argument("--restore", metavar="DOSYA", help="Veritabanını yedekten geri yükler ve çıkar")
    parser.add_argument("--yes", action="store_true", help="--restore ile: onay sorusunu atlar")
    args = parser.parse_args()

    if sys.version_info < MINIMUM_PYTHON:
        print(f"Python {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]} veya üzeri gerekli. Kullanılan sürüm: {sys.version.split()[0]}")
        return 2

    def interrupt(*_: object) -> None:
        raise KeyboardInterrupt

    # A plain termination request stops the child processes the same way Ctrl+C does.
    signal.signal(signal.SIGTERM, interrupt)

    if hasattr(signal, "SIGBREAK"):  # Windows: Ctrl+Break
        signal.signal(signal.SIGBREAK, interrupt)

    # Consoles with a legacy code page cannot print every Turkish letter; never fail on output.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    if args.check:
        return run_check(args)

    supervisor = Supervisor()
    try:
        env = ensure_env()
        if args.backup is not None or args.restore is not None:
            return run_archive(args, env)
        runner = run_docker if args.docker else run_local
        return runner(args, env, supervisor)
    except SetupError as exc:
        print(f"\nHata: {exc}\n", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    finally:
        supervisor.stop()


if __name__ == "__main__":
    raise SystemExit(main())
