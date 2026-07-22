"""Persistance : instances NPM déclarées et journal d'audit (SQLite)."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS instances (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    base_url    TEXT    NOT NULL,
    identity    TEXT    NOT NULL,
    secret_enc  TEXT    NOT NULL,
    verify_tls  INTEGER NOT NULL DEFAULT 1,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    instance  TEXT,
    target    TEXT,
    detail    TEXT,
    ok        INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit (ts DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        # WAL : lectures concurrentes sans bloquer les écritures. L'autocheckpoint
        # par défaut (1000 pages) est laissé actif — un WAL jamais checkpointé
        # grossit indéfiniment et finit par masquer les données au lecteur suivant.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # --- Instances ----------------------------------------------------------

    def list_instances(self, include_disabled: bool = True) -> list[dict[str, Any]]:
        sql = "SELECT * FROM instances"
        if not include_disabled:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY name COLLATE NOCASE"
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(sql)]

    def get_instance(self, instance_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM instances WHERE id = ?", (instance_id,)
            ).fetchone()
        return dict(row) if row else None

    def add_instance(
        self,
        name: str,
        base_url: str,
        identity: str,
        secret_enc: str,
        verify_tls: bool = True,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO instances (name, base_url, identity, secret_enc, "
                "verify_tls, enabled, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (name, base_url, identity, secret_enc, int(verify_tls), _now()),
            )
            return int(cur.lastrowid)

    def update_instance(self, instance_id: int, **fields: Any) -> None:
        allowed = {"name", "base_url", "identity", "secret_enc", "verify_tls", "enabled"}
        updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if not updates:
            return
        for key in ("verify_tls", "enabled"):
            if key in updates:
                updates[key] = int(bool(updates[key]))
        assignments = ", ".join(f"{k} = ?" for k in updates)
        with self.connect() as conn:
            conn.execute(
                f"UPDATE instances SET {assignments} WHERE id = ?",  # noqa: S608 — clés filtrées par `allowed`
                (*updates.values(), instance_id),
            )

    def delete_instance(self, instance_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM instances WHERE id = ?", (instance_id,))

    # --- Audit --------------------------------------------------------------

    def log(
        self,
        actor: str,
        action: str,
        instance: str | None = None,
        target: str | None = None,
        detail: str | None = None,
        ok: bool = True,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO audit (ts, actor, action, instance, target, detail, ok) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now(), actor, action, instance, target, detail, int(ok)),
            )

    def recent_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (min(limit, 1000),)
                )
            ]
