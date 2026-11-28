"""SQLite storage with WAL mode and write lock for high-concurrency safety."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional


class ReviewStorage:
    """Thread-safe SQLite repository using WAL mode for concurrent reads and serialized writes."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._conn_lock = threading.Lock()
        self._connections: List[sqlite3.Connection] = []
        self._local = threading.local()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.db_path), timeout=20, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=15000")
            self._local.conn = conn
            with self._conn_lock:
                self._connections.append(conn)
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._connect()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reviews (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    document_type TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    source_label TEXT NOT NULL,
                    overall_score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save(self, review: dict) -> dict:
        review_id = str(uuid.uuid4())[:8]
        created_at = datetime.now(timezone.utc).isoformat()
        stored = dict(review)
        stored["id"] = review_id
        stored["created_at"] = created_at
        payload = json.dumps(stored)

        with self._write_lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO reviews (
                    id, created_at, title, document_type, source_type,
                    source_label, overall_score, grade, verdict, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    created_at,
                    stored["title"],
                    stored["document_type"],
                    stored["source_type"],
                    stored["source_label"],
                    int(stored["overall_score"]),
                    stored["grade"],
                    stored["verdict"],
                    payload,
                ),
            )
            conn.commit()
        return stored

    def list_recent(self, limit: int = 30) -> List[dict]:
        conn = self._connect()
        rows = conn.execute(
            """
            SELECT id, created_at, title, document_type, source_type,
                   source_label, overall_score, grade, verdict
            FROM reviews
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get(self, review_id: str) -> Optional[dict]:
        conn = self._connect()
        row = conn.execute(
            "SELECT payload_json FROM reviews WHERE id = ?",
            (review_id,),
        ).fetchone()
        if not row:
            return None
        return json.loads(row["payload_json"])

    def delete(self, review_id: str) -> bool:
        with self._write_lock:
            conn = self._connect()
            cur = conn.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
            conn.commit()
            return cur.rowcount > 0

    def close_all(self) -> None:
        with self._write_lock, self._conn_lock:
            for conn in self._connections:
                try:
                    conn.close()
                except Exception:
                    pass
            self._connections.clear()
        self._local.conn = None
