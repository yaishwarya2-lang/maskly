import json
import os
import sqlite3
from datetime import datetime, timezone

VALID_ACTIONS = {"allow", "warn", "redact", "block", "error"}


def _db_path() -> str:
    return os.environ.get("AUDIT_DB", "audit.db")


def init_db() -> None:
    conn = sqlite3.connect(_db_path())
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user TEXT NOT NULL,
                action TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                entity_counts TEXT NOT NULL,
                latency_ms REAL NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def log_event(
    *,
    user: str,
    action: str,
    http_status: int,
    entity_counts: dict[str, int],
    latency_ms: float,
) -> None:
    if action not in VALID_ACTIONS:
        raise ValueError(f"invalid action: {action!r}")

    timestamp = datetime.now(timezone.utc).isoformat()
    entity_counts_json = json.dumps(entity_counts)

    init_db()
    conn = sqlite3.connect(_db_path())
    try:
        conn.execute(
            """
            INSERT INTO events (timestamp, user, action, http_status, entity_counts, latency_ms)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (timestamp, user, action, http_status, entity_counts_json, latency_ms),
        )
        conn.commit()
    finally:
        conn.close()


def get_events(limit: int = 50) -> list[dict]:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, user, action, http_status, entity_counts, latency_ms
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    finally:
        conn.close()
    return [dict(row) for row in rows]


def get_summary() -> dict:
    conn = sqlite3.connect(_db_path())
    try:
        rows = conn.execute("SELECT action, entity_counts, latency_ms FROM events").fetchall()
    finally:
        conn.close()

    total = len(rows)
    by_action: dict[str, int] = {}
    entity_type_counts: dict[str, int] = {}
    total_latency = 0.0

    for action, entity_counts_json, latency_ms in rows:
        by_action[action] = by_action.get(action, 0) + 1
        total_latency += latency_ms
        for entity_type, count in json.loads(entity_counts_json).items():
            entity_type_counts[entity_type] = entity_type_counts.get(entity_type, 0) + count

    avg_latency_ms = (total_latency / total) if total else 0.0

    return {
        "total": total,
        "by_action": by_action,
        "entity_type_counts": entity_type_counts,
        "avg_latency_ms": avg_latency_ms,
    }
