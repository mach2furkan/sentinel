"""Backup of the whole database into one file, and its restoration.

    python -m app.archive backup  FILE
    python -m app.archive restore FILE --yes
    python -m app.archive check   FILE

The file is a ZIP archive with one CSV file per table and a manifest that lists the version, the columns,
the row counts and a SHA-256 digest of every table. It is written through the database driver, so neither
pg_dump nor a matching PostgreSQL version is needed, and a backup of PostgreSQL 14 can go into 17.

All tables are read in one transaction and therefore belong to the same moment, while the server keeps
running. A restoration replaces every table in one transaction: it succeeds as a whole or changes nothing.
The file holds password digests and collected data. It is created readable by its owner only.
"""

import argparse
import asyncio
import hashlib
import json
import os
import sys
import tempfile
import zipfile
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

import asyncpg
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from . import __version__, asset_models, automation_models, models, schema, workbench_models  # noqa: F401 - registers the tables
from .config import get_settings
from .db import Base

FORMAT = 1
MANIFEST = "manifest.json"
CHUNK = 1 << 20


class ArchiveError(Exception):
    """The backup or restoration cannot go on; the message says why."""


def _options(url: str) -> dict[str, Any]:
    parsed = make_url(url)
    options = {"host": parsed.host, "port": parsed.port, "user": parsed.username, "password": parsed.password,
               "database": parsed.database}
    return {key: value for key, value in options.items() if value is not None}


def _tables() -> list[Any]:
    """The tables in an order in which every table comes after the ones it refers to."""
    return list(Base.metadata.sorted_tables)


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


async def _columns(connection: asyncpg.Connection, table: str) -> dict[str, bool]:
    """Column names of a table with whether they may be left out."""
    rows = await connection.fetch(
        "SELECT column_name, is_nullable = 'YES' OR column_default IS NOT NULL AS optional FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position", table,
    )
    return {row["column_name"]: row["optional"] for row in rows}


class _Digest:
    """A file that also computes the digest of what is written to it."""

    def __init__(self, target: Any) -> None:
        self.target, self.sha = target, hashlib.sha256()

    def write(self, data: bytes) -> int:
        self.sha.update(data)
        self.target.write(data)
        return len(data)


async def backup(url: str, path: Path) -> dict[str, Any]:
    """Write every table to the file. An existing file is only replaced once the new one is complete."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    os.close(handle)
    draft = Path(name)
    connection = await asyncpg.connect(**_options(url))
    try:
        manifest: dict[str, Any] = {
            "format": FORMAT, "version": __version__, "created_at": datetime.now(timezone.utc).isoformat(), "tables": [],
        }
        async with connection.transaction(isolation="repeatable_read", readonly=True):
            with zipfile.ZipFile(draft, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for table in _tables():
                    columns = list(await _columns(connection, table.name))
                    if not columns:
                        raise ArchiveError(f"{table.name} tablosu yok. Sunucuyu bu sürümle bir kez başlatın, sonra yedek alın.")
                    with archive.open(f"{table.name}.csv", "w", force_zip64=True) as member:
                        target = _Digest(member)
                        result = await connection.copy_from_table(table.name, columns=columns, output=target, format="csv")
                    manifest["tables"].append({
                        "name": table.name, "columns": columns, "rows": int(result.split()[-1]), "sha256": target.sha.hexdigest(),
                    })
                archive.writestr(MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=2))
        draft.replace(path)
        return manifest
    finally:
        await connection.close()
        draft.unlink(missing_ok=True)


def check(path: Path) -> dict[str, Any]:
    """Read the whole file and compare every table with the digest in the manifest."""
    try:
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read(MANIFEST))
            if manifest.get("format") != FORMAT:
                raise ArchiveError("Yedek dosyasının biçimi tanınmıyor")
            for entry in manifest["tables"]:
                sha = hashlib.sha256()
                with archive.open(f"{entry['name']}.csv") as member:
                    while chunk := member.read(CHUNK):
                        sha.update(chunk)
                if sha.hexdigest() != entry["sha256"]:
                    raise ArchiveError(f"Yedek dosyası bozuk: {entry['name']} tablosunun özeti uyuşmuyor")
    except FileNotFoundError as exc:
        raise ArchiveError(f"Dosya bulunamadı: {path}") from exc
    except (zipfile.BadZipFile, KeyError, TypeError, ValueError, EOFError, OSError) as exc:
        raise ArchiveError(f"Bu dosya geçerli bir Sentinel yedeği değil: {path}") from exc
    return manifest


async def _chunks(member: BinaryIO) -> AsyncIterator[bytes]:
    while chunk := member.read(CHUNK):
        yield chunk


async def restore(url: str, path: Path) -> dict[str, Any]:
    """Replace the contents of the database with those of the file."""
    manifest = check(path)
    engine = create_async_engine(url)
    try:
        async with engine.begin() as opened:
            await opened.run_sync(schema.upgrade)
    finally:
        await engine.dispose()

    entries = {entry["name"]: entry for entry in manifest["tables"]}
    tables = [table.name for table in _tables()]
    unknown = sorted(set(entries) - set(tables))
    if unknown:
        raise ArchiveError(f"Yedek daha yeni bir sürümden ({manifest['version']}): {', '.join(unknown)} tablosu bu sürümde yok")

    connection = await asyncpg.connect(**_options(url))
    try:
        for _ in range(10):
            others = await connection.fetchval(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() "
                "AND backend_type = 'client backend'"
            )
            if not others:
                break
            # A connection that was just closed, such as the one above, stays listed for a moment.
            await asyncio.sleep(0.2)
        else:
            raise ArchiveError(f"Veritabanını kullanan {others} bağlantı var. Önce sunucuyu durdurun.")
        async with connection.transaction():
            await connection.execute("TRUNCATE " + ", ".join(_quoted(name) for name in tables))
            with zipfile.ZipFile(path) as archive:
                for name in tables:
                    # A table added after the backup was made stays empty.
                    if name not in entries:
                        continue
                    present, stored = await _columns(connection, name), entries[name]["columns"]
                    foreign = sorted(set(stored) - set(present))
                    absent = sorted(column for column, optional in present.items() if column not in stored and not optional)
                    if foreign or absent:
                        raise ArchiveError(
                            f"Yedek bu sürümle uyuşmuyor ({manifest['version']}): {name} tablosu, "
                            f"sütun: {', '.join(foreign + absent)}"
                        )
                    with archive.open(f"{name}.csv") as member:
                        result = await connection.copy_to_table(name, columns=stored, source=_chunks(member), format="csv")  # type: ignore[arg-type]
                    if int(result.split()[-1]) != entries[name]["rows"]:
                        raise ArchiveError(f"{name} tablosunda beklenen satır sayısına ulaşılamadı")
            for name in tables:
                # New rows continue after the restored numbers.
                for column in await _columns(connection, name):
                    sequence = await connection.fetchval("SELECT pg_get_serial_sequence($1, $2)", _quoted(name), column)
                    if sequence:
                        await connection.execute(
                            f"SELECT setval('{sequence}', coalesce(max({_quoted(column)}), 0) + 1, false) FROM {_quoted(name)}"
                        )
    finally:
        await connection.close()
    return manifest


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.archive", description="Sentinel veritabanı yedeği")
    parser.add_argument("action", choices=("backup", "restore", "check"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--yes", action="store_true", help="Geri yüklemede veritabanındaki her şeyin silineceğini onaylar")
    args = parser.parse_args(arguments)
    url = get_settings().database_url
    try:
        if args.action == "backup":
            manifest = asyncio.run(backup(url, args.file))
        elif args.action == "check":
            manifest = check(args.file)
        elif not args.yes:
            raise ArchiveError("Geri yükleme veritabanındaki her şeyi siler. Onaylamak için --yes ekleyin.")
        else:
            manifest = asyncio.run(restore(url, args.file))
    except (ArchiveError, OSError, asyncpg.PostgresError) as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 1
    words = {"backup": "Yedek alındı", "restore": "Yedek geri yüklendi", "check": "Yedek sağlam"}
    rows = sum(entry["rows"] for entry in manifest["tables"])
    print(f"{words[args.action]}: {args.file} (sürüm {manifest['version']}, {len(manifest['tables'])} tablo, {rows} satır)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
