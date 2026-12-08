from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
import os
import sqlite3
import time
from typing import Any
import uuid

from dotenv import load_dotenv

from database import get_db_connection
from errors import raise_api_error

load_dotenv()


# Default configuration
DEFAULT_MAX_REQUESTS = 5
DEFAULT_WINDOW_SECONDS = 60
DEFAULT_DAILY_TOKEN_QUOTA = 200_000


# Read configuration from environment variables
MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", DEFAULT_MAX_REQUESTS))
WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", DEFAULT_WINDOW_SECONDS))
DAILY_TOKEN_QUOTA = int(os.getenv("DEFAULT_DAILY_TOKEN_QUOTA", DEFAULT_DAILY_TOKEN_QUOTA))


# In-memory sliding-window request storage (used when REDIS_URL is not configured)
user_request_logs: dict[int, deque[float]] = defaultdict(deque)
rate_limit_lock = asyncio.Lock()

# Atomic Redis Lua script for distributed sliding-window log rate limiting.
# Returns {allowed (1|0), remaining_or_retry_after}
_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_req = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= max_req then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest and oldest[2] then
        retry_ms = math.max(1000, window_ms - (now_ms - tonumber(oldest[2])))
    end
    return {0, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, max_req - count - 1}
"""

# Atomic Redis Lua script for distributed token-bucket rate limiting.
# Returns {allowed (1|0), remaining_or_retry_after}
_REDIS_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local now_s = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local refill_rate = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])

local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local last_ts = tonumber(data[2])
if not tokens or not last_ts then
    tokens = capacity
    last_ts = now_s
else
    local elapsed = math.max(0, now_s - last_ts)
    tokens = math.min(capacity, tokens + elapsed * refill_rate)
    last_ts = now_s
end

if tokens < cost then
    local deficit = cost - tokens
    local retry_s = math.ceil(deficit / refill_rate)
    redis.call('HMSET', key, 'tokens', tokens, 'ts', last_ts)
    redis.call('EXPIRE', key, math.ceil(capacity / refill_rate) + 60)
    return {0, math.max(1, retry_s)}
end

tokens = tokens - cost
redis.call('HMSET', key, 'tokens', tokens, 'ts', last_ts)
redis.call('EXPIRE', key, math.ceil(capacity / refill_rate) + 60)
return {1, tostring(tokens)}
"""


@dataclass
class _BucketState:
    tokens: float
    last_refill: float


class TokenBucketLimiter:
    """In-memory token-bucket limiter supporting controlled bursts and steady refill rates."""

    def __init__(self, capacity: float, refill_per_second: float) -> None:
        if capacity <= 0 or refill_per_second <= 0:
            raise ValueError("capacity and refill_per_second must be positive")
        self.capacity = float(capacity)
        self.refill_per_second = float(refill_per_second)
        self._buckets: dict[int, _BucketState] = {}
        self._lock = asyncio.Lock()

    async def consume(self, user_id: int, cost: float = 1.0) -> dict:
        now = time.monotonic()
        async with self._lock:
            state = self._buckets.get(user_id)
            if state is None:
                state = _BucketState(tokens=self.capacity, last_refill=now)
                self._buckets[user_id] = state
            else:
                elapsed = max(0.0, now - state.last_refill)
                state.tokens = min(self.capacity, state.tokens + elapsed * self.refill_per_second)
                state.last_refill = now

            if state.tokens < cost:
                deficit = cost - state.tokens
                retry_after = int(deficit / self.refill_per_second) + 1
                raise_api_error(
                    status_code=429,
                    error_code="RATE_LIMIT_EXCEEDED",
                    message="Token bucket rate limit exceeded.",
                    details={
                        "capacity": self.capacity,
                        "refill_per_second": self.refill_per_second,
                        "retry_after_seconds": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )

            state.tokens -= cost
            return {
                "capacity": self.capacity,
                "remaining_tokens": round(state.tokens, 3),
                "refill_per_second": self.refill_per_second,
            }


class RedisRateLimiter:
    """
    Multi-instance distributed rate limiter backed by atomic Redis Lua scripts.
    Supports both sliding-window log and token-bucket algorithms.
    """

    def __init__(self, redis_url: str | None = None, client: Any = None, key_prefix: str = "gw:rl") -> None:
        self.redis_url = redis_url or os.getenv("REDIS_URL", "").strip()
        self.key_prefix = key_prefix
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self.redis_url:
            raise RuntimeError("REDIS_URL is not configured.")
        import redis

        self._client = redis.Redis.from_url(self.redis_url, decode_responses=True)
        return self._client

    def check_sliding_window(self, user_id: int, max_requests: int, window_seconds: int) -> dict:
        client = self._get_client()
        key = f"{self.key_prefix}:sw:{user_id}"
        now_ms = int(time.time() * 1000)
        window_ms = int(window_seconds * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex[:8]}"

        allowed, val = client.eval(_REDIS_SLIDING_WINDOW_LUA, 1, key, now_ms, window_ms, max_requests, member)
        if int(allowed) == 0:
            retry_after = max(1, int(val))
            raise_api_error(
                status_code=429,
                error_code="RATE_LIMIT_EXCEEDED",
                message="Rate limit exceeded.",
                details={
                    "limit": max_requests,
                    "window_seconds": window_seconds,
                    "retry_after_seconds": retry_after,
                    "backend": "redis",
                },
                headers={"Retry-After": str(retry_after)},
            )
        return {
            "limit": max_requests,
            "window_seconds": window_seconds,
            "remaining_requests": int(val),
            "backend": "redis",
        }

    def consume_token_bucket(
        self,
        user_id: int,
        capacity: float,
        refill_per_second: float,
        cost: float = 1.0,
    ) -> dict:
        client = self._get_client()
        key = f"{self.key_prefix}:tb:{user_id}"
        now_s = time.time()

        allowed, val = client.eval(_REDIS_TOKEN_BUCKET_LUA, 1, key, now_s, capacity, refill_per_second, cost)
        if int(allowed) == 0:
            retry_after = max(1, int(val))
            raise_api_error(
                status_code=429,
                error_code="RATE_LIMIT_EXCEEDED",
                message="Token bucket rate limit exceeded.",
                details={
                    "capacity": capacity,
                    "refill_per_second": refill_per_second,
                    "retry_after_seconds": retry_after,
                    "backend": "redis",
                },
                headers={"Retry-After": str(retry_after)},
            )
        return {
            "capacity": capacity,
            "remaining_tokens": round(float(val), 3),
            "refill_per_second": refill_per_second,
            "backend": "redis",
        }


_DEFAULT_REDIS_LIMITER: RedisRateLimiter | None = None


async def check_rate_limit(user_id: int) -> dict:
    """
    Check whether a user has exceeded the sliding-window request rate limit.
    Uses atomic Redis Lua script when REDIS_URL is configured; otherwise in-memory limiter.
    """
    global _DEFAULT_REDIS_LIMITER
    redis_url = os.getenv("REDIS_URL", "").strip()
    if redis_url:
        if _DEFAULT_REDIS_LIMITER is None or _DEFAULT_REDIS_LIMITER.redis_url != redis_url:
            _DEFAULT_REDIS_LIMITER = RedisRateLimiter(redis_url=redis_url)
        return await asyncio.to_thread(
            _DEFAULT_REDIS_LIMITER.check_sliding_window,
            user_id,
            MAX_REQUESTS,
            WINDOW_SECONDS,
        )

    current_time = time.monotonic()

    async with rate_limit_lock:
        request_times = user_request_logs[user_id]

        while request_times and current_time - request_times[0] > WINDOW_SECONDS:
            request_times.popleft()

        if len(request_times) >= MAX_REQUESTS:
            retry_after = int(WINDOW_SECONDS - (current_time - request_times[0])) + 1

            raise_api_error(
                status_code=429,
                error_code="RATE_LIMIT_EXCEEDED",
                message="Rate limit exceeded.",
                details={
                    "limit": MAX_REQUESTS,
                    "window_seconds": WINDOW_SECONDS,
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        request_times.append(current_time)
        remaining_requests = MAX_REQUESTS - len(request_times)

        return {
            "limit": MAX_REQUESTS,
            "window_seconds": WINDOW_SECONDS,
            "remaining_requests": remaining_requests,
        }


def check_daily_token_quota(user_id: int, estimated_tokens: int = 0) -> dict:
    """
    Enforce per-user daily LLM token budget using today's UTC usage in chat_logs.
    Works across both SQLite and PostgreSQL via database.py adapter.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        quota = DAILY_TOKEN_QUOTA
        try:
            cursor.execute("SELECT daily_token_quota FROM users WHERE id = ?", (user_id,))
            user_row = cursor.fetchone()
            if user_row and user_row["daily_token_quota"] is not None:
                quota = int(user_row["daily_token_quota"])
        except Exception:
            quota = DAILY_TOKEN_QUOTA

        try:
            cursor.execute(
                """
                SELECT COALESCE(SUM(tokens_used), 0) AS used_today
                FROM chat_logs
                WHERE user_id = ?
                AND date(created_at) = date('now')
                """,
                (user_id,),
            )
            usage_row = cursor.fetchone()
            used_today = int(usage_row["used_today"]) if usage_row else 0
        except (sqlite3.OperationalError, Exception):
            used_today = 0
    finally:
        conn.close()

    if quota > 0 and used_today + max(0, estimated_tokens) > quota:
        raise_api_error(
            status_code=429,
            error_code="TOKEN_QUOTA_EXCEEDED",
            message="Daily token quota exceeded.",
            details={
                "daily_token_quota": quota,
                "tokens_used_today": used_today,
                "estimated_request_tokens": estimated_tokens,
            },
        )

    return {
        "daily_token_quota": quota,
        "tokens_used_today": used_today,
        "remaining_tokens_today": max(0, quota - used_today),
    }
