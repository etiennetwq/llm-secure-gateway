"""Unit tests for PostgreSQL SQL translation/adapter and Redis Lua distributed rate limiters."""

from __future__ import annotations

from fastapi import HTTPException
import pytest

import database
import init_db
import rate_limiter


def test_translate_sql_for_postgres_handles_placeholders_quotes_and_dates():
    sql = (
        "SELECT COALESCE(SUM(tokens_used), 0) FROM chat_logs "
        "WHERE user_id = ? AND prompt != 'why?' AND date(created_at) = date('now')"
    )
    pg_sql = database.translate_sql_for_postgres(sql)
    assert "WHERE user_id = %s" in pg_sql
    assert "prompt != 'why?'" in pg_sql
    assert "CAST(created_at AS DATE) = CURRENT_DATE" in pg_sql


def test_postgres_connection_adapter_translates_queries_and_commits():
    executed = []

    class FakeRawCursor:
        rowcount = 1

        def execute(self, sql, params=None):
            executed.append((sql, params))

        def fetchone(self):
            return {"id": 7, "username": "alice"}

        def fetchall(self):
            return [{"id": 7}]

        def close(self):
            pass

    class FakeRawConn:
        def __init__(self):
            self.committed = False
            self.closed = False

        def cursor(self):
            return FakeRawCursor()

        def commit(self):
            self.committed = True

        def rollback(self):
            pass

        def close(self):
            self.closed = True

    raw = FakeRawConn()
    adapter = database.PostgresConnectionAdapter(raw)
    cur = adapter.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = ?", (7,))
    assert cur.fetchone()["username"] == "alice"
    adapter.commit()
    adapter.close()

    assert executed[0] == ("SELECT id, username FROM users WHERE id = %s", (7,))
    assert raw.committed is True
    assert raw.closed is True


def test_init_database_postgresql_branch(monkeypatch):
    statements = []

    class FakeCursor:
        def execute(self, sql, params=None):
            statements.append((sql.strip(), params))

    class FakeConn:
        def cursor(self):
            return FakeCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

        def close(self):
            pass

    monkeypatch.setenv("DATABASE_URL", "postgresql://gateway:pw@localhost:5432/gateway")
    monkeypatch.setattr(init_db, "get_db_connection", lambda: FakeConn())

    init_db.init_database()
    joined = "\n".join(s for s, _ in statements)
    assert "SERIAL PRIMARY KEY" in joined
    assert "ON CONFLICT (username) DO NOTHING" in joined


class FakeRedisEvalClient:
    """In-memory emulator matching the exact contract of our sliding-window & token-bucket Lua scripts."""

    def __init__(self):
        self.sw_windows: dict[str, list[int]] = {}
        self.tb_buckets: dict[str, tuple[float, float]] = {}

    def eval(self, script, numkeys, key, *args):
        if "ZREMRANGEBYSCORE" in script:
            now_ms, window_ms, max_req = int(args[0]), int(args[1]), int(args[2])
            hist = [ts for ts in self.sw_windows.get(key, []) if ts > now_ms - window_ms]
            if len(hist) >= max_req:
                retry_s = max(1, (window_ms - (now_ms - hist[0]) + 999) // 1000)
                self.sw_windows[key] = hist
                return [0, retry_s]
            hist.append(now_ms)
            self.sw_windows[key] = hist
            return [1, max_req - len(hist)]

        # Token bucket script
        now_s, capacity, refill, cost = float(args[0]), float(args[1]), float(args[2]), float(args[3])
        tokens, last_ts = self.tb_buckets.get(key, (capacity, now_s))
        tokens = min(capacity, tokens + max(0.0, now_s - last_ts) * refill)
        if tokens < cost:
            retry_s = max(1, int((cost - tokens) / refill) + 1)
            self.tb_buckets[key] = (tokens, now_s)
            return [0, retry_s]
        tokens -= cost
        self.tb_buckets[key] = (tokens, now_s)
        return [1, str(tokens)]


def test_redis_rate_limiter_sliding_window_and_token_bucket():
    fake_redis = FakeRedisEvalClient()
    limiter = rate_limiter.RedisRateLimiter(client=fake_redis)

    r1 = limiter.check_sliding_window(user_id=1, max_requests=2, window_seconds=60)
    assert r1["backend"] == "redis"
    assert r1["remaining_requests"] == 1
    r2 = limiter.check_sliding_window(user_id=1, max_requests=2, window_seconds=60)
    assert r2["remaining_requests"] == 0

    with pytest.raises(HTTPException) as exc_info:
        limiter.check_sliding_window(user_id=1, max_requests=2, window_seconds=60)
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers["Retry-After"]

    # Token bucket burst + rejection
    tb1 = limiter.consume_token_bucket(user_id=2, capacity=2.0, refill_per_second=0.5, cost=1.0)
    assert tb1["remaining_tokens"] == 1.0
    tb2 = limiter.consume_token_bucket(user_id=2, capacity=2.0, refill_per_second=0.5, cost=1.0)
    assert tb2["remaining_tokens"] == 0.0
    with pytest.raises(HTTPException) as tb_exc:
        limiter.consume_token_bucket(user_id=2, capacity=2.0, refill_per_second=0.5, cost=1.0)
    assert tb_exc.value.status_code == 429
