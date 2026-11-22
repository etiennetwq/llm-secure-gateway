from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
import os
import sqlite3
import time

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


# In-memory sliding-window request storage
user_request_logs: dict[int, deque[float]] = defaultdict(deque)

# Lock to avoid race conditions during concurrent requests
rate_limit_lock = asyncio.Lock()


@dataclass
class _BucketState:
    tokens: float
    last_refill: float


class TokenBucketLimiter:
    """
    In-memory token-bucket limiter supporting controlled bursts and steady refill rates.
    Designed for single-instance deployment; replace state backend with Redis Lua script for multi-node.
    """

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


async def check_rate_limit(user_id: int) -> dict:
    """
    Check whether a user has exceeded the sliding-window request rate limit.
    """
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

    Raises HTTP 429 (TOKEN_QUOTA_EXCEEDED) when consumed + estimated tokens exceed quota.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Look up user-specific quota if the column exists; fallback to global default
        quota = DAILY_TOKEN_QUOTA
        try:
            cursor.execute("SELECT daily_token_quota FROM users WHERE id = ?", (user_id,))
            user_row = cursor.fetchone()
            if user_row and user_row["daily_token_quota"] is not None:
                quota = int(user_row["daily_token_quota"])
        except sqlite3.OperationalError:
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
        except sqlite3.OperationalError:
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
