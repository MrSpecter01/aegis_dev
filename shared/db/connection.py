"""Durable SQLite / PostgreSQL abstraction for IAM state and audit logs."""

import logging
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger("aegis.db")

_SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS iam_roles (
        name TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        description TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS iam_users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL,
        enabled INTEGER NOT NULL,
        telegram_user_id TEXT,
        extra_scopes TEXT NOT NULL,
        revoked_scopes TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS iam_api_keys (
        key_hash TEXT PRIMARY KEY,
        key_id TEXT UNIQUE NOT NULL,
        user_id TEXT NOT NULL,
        label TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked INTEGER NOT NULL,
        revoked_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS iam_temp_grants (
        user_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        granted_by TEXT NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (user_id, scope)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_interactions (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        direction TEXT NOT NULL,
        category TEXT NOT NULL,
        actor TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        key_id TEXT NOT NULL,
        credential_ref TEXT NOT NULL,
        target TEXT NOT NULL,
        action TEXT NOT NULL,
        external INTEGER NOT NULL,
        status TEXT NOT NULL,
        incident_id TEXT NOT NULL,
        latency_ms REAL,
        details TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_interactions_ts ON audit_interactions(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_audit_interactions_incident ON audit_interactions(incident_id)",
]


def _translate_qmarks_to_percent(sql: str) -> str:
    """Replace '?' bind placeholders outside single-quoted string literals with '%s'."""
    out: List[str] = []
    in_single_quote = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single_quote and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single_quote = not in_single_quote
        elif ch == "?" and not in_single_quote:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class DurableDB:
    """Thread-safe durable SQL wrapper supporting PostgreSQL (psycopg) and SQLite."""

    def __init__(self, database_url: str) -> None:
        cleaned = (database_url or "").strip()
        if not cleaned:
            raise ValueError("database_url must not be empty")
        self.database_url = cleaned
        self._lock = threading.RLock()
        self._conn: Any = None

        lower = cleaned.lower()
        if lower.startswith("sqlite:///"):
            self.backend = "sqlite"
            raw_path = cleaned[len("sqlite:///"):]
            if raw_path != ":memory:":
                db_path = Path(raw_path)
                db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(raw_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        elif lower.startswith("postgresql://") or lower.startswith("postgres://"):
            self.backend = "postgres"
            self._connect_postgres()
        else:
            raise ValueError(
                f"Unsupported DATABASE_URL scheme '{cleaned}'; expected postgresql:// or sqlite:///"
            )

    def _connect_postgres(self) -> Any:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is required for PostgreSQL DATABASE_URL connections"
            ) from exc

        if self._conn is not None:
            try:
                if not getattr(self._conn, "closed", False):
                    return self._conn
            except Exception:
                pass
        self._conn = psycopg.connect(self.database_url, row_factory=dict_row)
        return self._conn

    def _ensure_conn(self) -> Any:
        if self.backend == "sqlite":
            if self._conn is None:
                raise RuntimeError("SQLite connection is closed")
            return self._conn
        return self._connect_postgres()

    def _prepare_sql(self, sql: str) -> str:
        if self.backend == "postgres":
            return _translate_qmarks_to_percent(sql)
        return sql

    @staticmethod
    def _row_to_dict(row: Any) -> Optional[Dict[str, Any]]:
        if row is None:
            return None
        if isinstance(row, dict):
            return dict(row)
        if isinstance(row, sqlite3.Row):
            return {k: row[k] for k in row.keys()}
        return dict(row)

    def init_schema(self) -> None:
        with self._lock:
            conn = self._ensure_conn()
            for stmt in _SCHEMA_STATEMENTS:
                sql = self._prepare_sql(stmt)
                cur = conn.execute(sql)
                if cur is not None and hasattr(cur, "close"):
                    cur.close()
            conn.commit()

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        with self._lock:
            conn = self._ensure_conn()
            try:
                cur = conn.execute(self._prepare_sql(sql), params)
                if cur is not None and hasattr(cur, "close"):
                    cur.close()
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise

    def executemany(self, sql: str, seq_of_params: Iterable[Tuple[Any, ...]]) -> None:
        with self._lock:
            conn = self._ensure_conn()
            try:
                prepared = self._prepare_sql(sql)
                if hasattr(conn, "executemany"):
                    conn.executemany(prepared, seq_of_params)
                else:
                    cur = conn.cursor()
                    try:
                        cur.executemany(prepared, seq_of_params)
                    finally:
                        cur.close()
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise

    def fetchone(self, sql: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._ensure_conn()
            cur = conn.execute(self._prepare_sql(sql), params)
            try:
                row = cur.fetchone()
                if self.backend == "postgres":
                    conn.commit()
                return self._row_to_dict(row)
            finally:
                if cur is not None and hasattr(cur, "close"):
                    cur.close()

    def fetchall(self, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._ensure_conn()
            cur = conn.execute(self._prepare_sql(sql), params)
            try:
                rows = cur.fetchall() or []
                if self.backend == "postgres":
                    conn.commit()
                return [d for r in rows if (d := self._row_to_dict(r)) is not None]
            finally:
                if cur is not None and hasattr(cur, "close"):
                    cur.close()

    def ping(self) -> bool:
        try:
            row = self.fetchone("SELECT 1 AS ok")
            return bool(row and row.get("ok") == 1)
        except Exception as exc:
            logger.warning("DurableDB ping failed: %s", exc)
            return False

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None


def build_durable_db(database_url: Optional[str] = None) -> DurableDB:
    """Construct DurableDB from explicit URL or DATABASE_URL env var and initialize schema."""
    resolved = (database_url or os.getenv("DATABASE_URL") or "").strip()
    if not resolved:
        resolved = "sqlite:///data/aegis.db"
    db = DurableDB(resolved)
    db.init_schema()
    return db
