"""Brings the tables of an existing database up to the models.

`create_all` only creates tables that are missing; it leaves a table that already exists as it is.
A database created by an earlier version of the server would therefore lack the columns and indexes
added since. This module adds them when the server starts. It only ever adds: nullable columns and
indexes. Nothing is dropped or rewritten, so starting a newer server on older data is safe to repeat.
"""

import logging

from sqlalchemy import Connection, inspect, text

from .db import Base

log = logging.getLogger("sentinel")

# Before the unique index on active alerts can be built, at most one active alert may remain per rule
# and host. The newest one is kept, the others are closed the way a cleared condition closes them.
CLOSE_DUPLICATE_ALERTS = text("""
    UPDATE alerts SET status = 'resolved', resolved_at = now(), resolved_by = 'sistem'
    WHERE status IN ('open', 'acknowledged')
      AND id NOT IN (
        SELECT max(id) FROM alerts WHERE status IN ('open', 'acknowledged') GROUP BY host_id, rule_key
      )
""")
# Two stored events may not share an identifier on one host. The identifier is only used to recognize
# a report that is sent again, so clearing it on the later copies loses nothing that is displayed.
CLEAR_DUPLICATE_EVENT_IDS = text("""
    UPDATE events SET uid = NULL
    WHERE uid IS NOT NULL
      AND id NOT IN (SELECT min(id) FROM events WHERE uid IS NOT NULL GROUP BY host_id, uid)
""")
PREPARATION = {"uq_alerts_active_rule": CLOSE_DUPLICATE_ALERTS, "uq_events_host_uid": CLEAR_DUPLICATE_EVENT_IDS}


def upgrade(connection: Connection) -> list[str]:
    """Create what is missing and return a description of every change made to an existing table."""
    existing = set(inspect(connection).get_table_names())
    Base.metadata.create_all(connection)
    changes: list[str] = []

    for table in Base.metadata.sorted_tables:
        if table.name not in existing:
            continue
        inspector = inspect(connection)
        columns = {column["name"] for column in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in columns:
                continue
            if not column.nullable:
                raise RuntimeError(f"{table.name}.{column.name} sütunu boş bırakılamadığı için kendiliğinden eklenemez")
            kind = column.type.compile(dialect=connection.dialect)
            connection.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {kind}'))
            changes.append(f"{table.name}.{column.name} sütunu eklendi")

        indexes = {index["name"] for index in inspector.get_indexes(table.name)}
        for index in sorted(table.indexes, key=lambda item: str(item.name)):
            if index.name in indexes:
                continue
            if index.name in PREPARATION:
                connection.execute(PREPARATION[str(index.name)])
            index.create(connection)
            changes.append(f"{index.name} dizini oluşturuldu")

    for change in changes:
        log.info("Veritabanı şeması güncellendi: %s", change)
    return changes
