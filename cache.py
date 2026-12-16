import json
import sqlite3
import threading
import time
from pathlib import Path

DB_PATH = Path("ioc_cache.db")
DEFAULT_TTL_SECONDS = 86400  # 24 hours
_DB_LOCK = threading.Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_cache (
            provider TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            response_json TEXT NOT NULL,
            cached_at REAL NOT NULL,
            PRIMARY KEY (provider, ioc_value)
        )
        """
    )
    return conn


def get_cached(provider: str, ioc_value: str, ttl: int = DEFAULT_TTL_SECONDS) -> dict | None:
    """Return cached JSON dict if it exists and hasn't expired."""
    with _DB_LOCK, _connect() as conn:
        row = conn.execute(
            "SELECT response_json, cached_at FROM ioc_cache WHERE provider = ? AND ioc_value = ?",
            (provider, ioc_value),
        ).fetchone()

    if not row:
        return None

    response_json, cached_at = row
    if (time.time() - cached_at) > ttl:
        return None

    return json.loads(response_json)


def set_cached(provider: str, ioc_value: str, data: dict) -> None:
    """Store or update a provider's JSON response in the cache."""
    with _DB_LOCK, _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO ioc_cache (provider, ioc_value, response_json, cached_at)
            VALUES (?, ?, ?, ?)
            """,
            (provider, ioc_value, json.dumps(data), time.time()),
        )


def clear_cache() -> None:
    """Delete all cached entries."""
    if DB_PATH.exists():
        with _DB_LOCK, _connect() as conn:
            conn.execute("DELETE FROM ioc_cache")
