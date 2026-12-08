import sqlite3

from auth import hash_api_key, is_hashed_api_key
from database import get_database_backend, get_database_path, get_db_connection


def add_column_if_missing(
    cursor: sqlite3.Cursor,
    table_name: str,
    column_name: str,
    column_definition: str,
) -> None:
    """Add a column to an existing SQLite table only if it does not exist."""
    cursor.execute(f"PRAGMA table_info({table_name})")
    existing_columns = [row[1] for row in cursor.fetchall()]
    if column_name not in existing_columns:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_definition}")


def _init_postgres_database() -> None:
    """Initialize PostgreSQL tables, indexes, and default admin account idempotently."""
    conn = get_db_connection()
    cursor = conn.cursor()
    print("Initializing the PostgreSQL security gateway database schema...")
    try:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                api_key_hash TEXT NOT NULL,
                is_active INTEGER DEFAULT 1,
                is_admin INTEGER DEFAULT 0,
                daily_token_quota INTEGER DEFAULT 200000
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_logs (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id),
                prompt TEXT,
                response TEXT,
                tokens_used INTEGER,
                request_status TEXT DEFAULT 'success',
                risk_score INTEGER,
                risk_level TEXT,
                risk_category TEXT,
                risk_action TEXT,
                model TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS security_alerts (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id),
                blocked_prompt TEXT,
                attack_type TEXT,
                client_ip TEXT,
                event_type TEXT DEFAULT 'prompt_blocked',
                severity TEXT,
                risk_score INTEGER,
                action TEXT,
                endpoint TEXT,
                details TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                review_label TEXT,
                reviewed_at TIMESTAMP
            )
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_chat_logs_user_created ON chat_logs(user_id, created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_user_ts ON security_alerts(user_id, timestamp)")

        cursor.execute(
            """
            INSERT INTO users (username, api_key_hash, is_active, is_admin)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (username) DO NOTHING
            """,
            ("etienne_test", hash_api_key("test_token_123"), 1, 1),
        )
        conn.commit()
        print("PostgreSQL schema initialized successfully.")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_database() -> None:
    """
    Initialize the gateway database schema (PostgreSQL when DATABASE_URL is set, else SQLite).
    """
    if get_database_backend() == "postgresql":
        _init_postgres_database()
        return

    database_path = get_database_path()
    conn = sqlite3.connect(database_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA foreign_keys = ON")

    print("Initializing the security gateway database schema...")

    try:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                api_key_hash TEXT NOT NULL,
                is_active INTEGER DEFAULT 1
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                prompt TEXT,
                response TEXT,
                tokens_used INTEGER,
                request_status TEXT DEFAULT 'success',
                risk_score INTEGER,
                risk_level TEXT,
                risk_category TEXT,
                risk_action TEXT,
                model TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                blocked_prompt TEXT,
                attack_type TEXT,
                client_ip TEXT,
                event_type TEXT DEFAULT 'prompt_blocked',
                severity TEXT,
                risk_score INTEGER,
                action TEXT,
                endpoint TEXT,
                details TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )

        # Lightweight migrations for existing local SQLite databases
        add_column_if_missing(cursor, "users", "is_admin", "INTEGER DEFAULT 0")
        add_column_if_missing(cursor, "users", "daily_token_quota", "INTEGER DEFAULT 200000")

        add_column_if_missing(cursor, "chat_logs", "request_status", "TEXT DEFAULT 'success'")
        add_column_if_missing(cursor, "chat_logs", "risk_score", "INTEGER")
        add_column_if_missing(cursor, "chat_logs", "risk_level", "TEXT")
        add_column_if_missing(cursor, "chat_logs", "risk_category", "TEXT")
        add_column_if_missing(cursor, "chat_logs", "risk_action", "TEXT")
        add_column_if_missing(cursor, "chat_logs", "model", "TEXT")

        add_column_if_missing(cursor, "security_alerts", "event_type", "TEXT DEFAULT 'prompt_blocked'")
        add_column_if_missing(cursor, "security_alerts", "severity", "TEXT")
        add_column_if_missing(cursor, "security_alerts", "risk_score", "INTEGER")
        add_column_if_missing(cursor, "security_alerts", "action", "TEXT")
        add_column_if_missing(cursor, "security_alerts", "endpoint", "TEXT")
        add_column_if_missing(cursor, "security_alerts", "details", "TEXT")
        add_column_if_missing(cursor, "security_alerts", "review_label", "TEXT")
        add_column_if_missing(cursor, "security_alerts", "reviewed_at", "DATETIME")

        try:
            cursor.execute(
                """
                INSERT OR IGNORE INTO users
                (id, username, api_key_hash, is_active, is_admin)
                VALUES (?, ?, ?, ?, ?)
                """,
                (1, "etienne_test", hash_api_key("test_token_123"), 1, 1),
            )
            cursor.execute("UPDATE users SET is_active = 1, is_admin = 1 WHERE id = ?", (1,))
        except sqlite3.IntegrityError:
            pass

        # Migrate any legacy plaintext api_key_hash values in-place
        cursor.execute("SELECT id, api_key_hash FROM users")
        for row_id, stored_value in cursor.fetchall():
            if stored_value and not is_hashed_api_key(stored_value):
                cursor.execute(
                    "UPDATE users SET api_key_hash = ? WHERE id = ?",
                    (hash_api_key(stored_value), row_id),
                )

        conn.commit()
        print(f"Database schema initialized successfully! '{database_path}' is ready.")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    init_database()
