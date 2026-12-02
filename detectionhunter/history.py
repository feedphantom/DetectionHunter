"""Local SQLite history stores minimized findings, never source log records."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path

from hunter_common import utc_now

MAX_HISTORY = 20


def db_path() -> Path:
    base = Path(os.environ.get("DETECTIONHUNTER_DATA_DIR", str(Path(__file__).resolve().parent.parent / "data"))).expanduser()
    base.mkdir(parents=True, exist_ok=True)
    return base / "history.sqlite3"


@contextmanager
def _connect():
    connection = sqlite3.connect(db_path(), timeout=10)
    try:
        connection.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, label TEXT NOT NULL, event_count INTEGER NOT NULL, finding_count INTEGER NOT NULL, bundle TEXT NOT NULL)")
        with connection:
            yield connection
    finally:
        connection.close()


def save_run(label: str, event_count: int, bundle: dict) -> str:
    run_id = uuid.uuid4().hex
    payload = json.dumps(bundle, ensure_ascii=False)
    if len(payload.encode("utf-8")) > 30 * 1024 * 1024:
        raise ValueError("El historial supera 30 MiB / History payload exceeds 30 MiB; download results instead.")
    with _connect() as connection:
        connection.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)", (run_id, utc_now(), label[:160], event_count, len(bundle.get("findings", [])), payload))
        connection.execute("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY created_at DESC LIMIT ?)", (MAX_HISTORY,))
    return run_id


def list_runs() -> list[dict]:
    with _connect() as connection:
        connection.row_factory = sqlite3.Row
        return [dict(row) for row in connection.execute("SELECT id, created_at, label, event_count, finding_count FROM runs ORDER BY created_at DESC LIMIT ?", (MAX_HISTORY,))]


def get_run(run_id: str) -> dict:
    with _connect() as connection:
        row = connection.execute("SELECT bundle FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not row:
        raise ValueError("Ejecución no encontrada / Run not found.")
    return json.loads(row[0])


def clear_history() -> None:
    with _connect() as connection:
        connection.execute("DELETE FROM runs")
        connection.commit()
        connection.execute("VACUUM")
