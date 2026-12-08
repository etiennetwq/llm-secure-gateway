"""
Dual-backend database layer supporting SQLite (local dev/tests) and PostgreSQL (production).

Set DATABASE_URL=postgresql://user:pass@host:5432/dbname to activate PostgreSQL;
otherwise defaults to SQLite at DATABASE_PATH (default: secure_gateway.db).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import sqlite3
from typing import Any


def get_database_path() -> Path:
    """Return the shared SQLite path, overridable for local containers."""
    return Path(os.getenv("DATABASE_PATH", "secure_gateway.db"))


def get_database_url() -> str:
    """Return DATABASE_URL if configured, otherwise empty string."""
    return os.getenv("DATABASE_URL", "").strip()


def get_database_backend() -> str:
    """Return 'postgresql' when DATABASE_URL points to Postgres, else 'sqlite'."""
    url = get_database_url().lower()
    if url.startswith("postgresql://") or url.startswith("postgres://"):
        return "postgresql"
    return "sqlite"


def translate_sql_for_postgres(sql: str) -> str:
    """
    Convert SQLite-flavored parameter placeholders ('?') and date helpers into PostgreSQL syntax
    while leaving single-quoted string literals untouched.
    """
    sql = re.sub(
        r"date\(\s*created_at\s*\)\s*=\s*date\(\s*'now'\s*\)",
        "CAST(created_at AS DATE) = CURRENT_DATE",
        sql,
        flags=re.IGNORECASE,
    )
    out: list[str] = []
    in_single_quote = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch == "'":
            if in_single_quote and i + 1 < len(sql) and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_single_quote = not in_single_quote
            out.append(ch)
        elif ch == "?" and not in_single_quote:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class PostgresCursorAdapter:
    """Wraps a psycopg/psycopg2 cursor to accept '?' placeholders and return dict-like rows."""

    def __init__(self, raw_cursor: Any) -> None:
        self._cursor = raw_cursor

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    def execute(self, sql: str, params: tuple | list | None = None) -> PostgresCursorAdapter:
        pg_sql = translate_sql_for_postgres(sql)
        if params is None:
            self._cursor.execute(pg_sql)
        else:
            self._cursor.execute(pg_sql, params)
        return self

    def executemany(self, sql: str, seq_of_params: list[tuple]) -> PostgresCursorAdapter:
        pg_sql = translate_sql_for_postgres(sql)
        self._cursor.executemany(pg_sql, seq_of_params)
        return self

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cursor.fetchall()

    def close(self) -> None:
        self._cursor.close()


class PostgresConnectionAdapter:
    """DB-API adapter making PostgreSQL connections drop-in compatible with sqlite3.Row usage."""

    backend = "postgresql"

    def __init__(self, raw_conn: Any, cursor_factory: Any = None) -> None:
        self._conn = raw_conn
        self._cursor_factory = cursor_factory

    def cursor(self) -> PostgresCursorAdapter:
        if self._cursor_factory is not None:
            return PostgresCursorAdapter(self._conn.cursor(cursor_factory=self._cursor_factory))
        return PostgresCursorAdapter(self._conn.cursor())

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def _connect_postgres(database_url: str) -> PostgresConnectionAdapter:
    try:
        import psycopg
        from psycopg.rows import dict_row

        raw_conn = psycopg.connect(database_url, row_factory=dict_row)
        return PostgresConnectionAdapter(raw_conn)
    except ImportError:
        pass

    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        raw_conn = psycopg2.connect(database_url)
        return PostgresConnectionAdapter(raw_conn, cursor_factory=RealDictCursor)
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL DATABASE_URL is set, but neither 'psycopg' nor 'psycopg2' is installed. "
            "Install dependencies via: pip install -r requirements-prod.txt"
        ) from exc


def get_db_connection() -> Any:
    """
    Return a configured database connection (PostgreSQL if DATABASE_URL is set, else SQLite).
    """
    if get_database_backend() == "postgresql":
        return _connect_postgres(get_database_url())

    conn = sqlite3.connect(get_database_path())
    conn.row_factory = sqlite3.Row
    return conn
