import hashlib
import hmac
import os
from fastapi import Header
from database import get_db_connection
from errors import raise_api_error

HASH_PREFIX = "sha256:"


def hash_api_key(api_key: str) -> str:
    """
    Hash an API key using SHA-256 (or HMAC-SHA256 when GATEWAY_API_KEY_PEPPER is set).

    Stored format: 'sha256:<64-char hex digest>'.
    """
    pepper = os.getenv("GATEWAY_API_KEY_PEPPER", "").strip()
    key_bytes = api_key.encode("utf-8")
    if pepper:
        digest = hmac.new(pepper.encode("utf-8"), key_bytes, hashlib.sha256).hexdigest()
    else:
        digest = hashlib.sha256(key_bytes).hexdigest()
    return f"{HASH_PREFIX}{digest}"


def is_hashed_api_key(value: str | None) -> bool:
    """Return True if value already follows the stored hash format."""
    if not value or not value.startswith(HASH_PREFIX):
        return False
    hex_part = value[len(HASH_PREFIX):]
    return len(hex_part) == 64 and all(c in "0123456789abcdef" for c in hex_part.lower())


def _lookup_active_user(raw_api_key: str, include_admin: bool = False) -> dict | None:
    """
    Look up an active user by hashed API key using constant-time verification.
    Plaintext values stored in api_key_hash are never accepted.
    """
    computed_hash = hash_api_key(raw_api_key)
    columns = "id, api_key_hash, is_admin" if include_admin else "id, api_key_hash"

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT {columns}
            FROM users
            WHERE api_key_hash = ?
            AND is_active = 1
            """,
            (computed_hash,),
        )
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        return None

    stored_hash = row["api_key_hash"]
    if not is_hashed_api_key(stored_hash):
        return None
    if not hmac.compare_digest(stored_hash, computed_hash):
        return None

    return dict(row)


def _extract_raw_key(
    x_api_key: str | None,
    authorization: str | None = None,
) -> str:
    """Extract raw API key from X-API-Key or Authorization: Bearer header."""
    candidate: str | None = None

    if x_api_key is not None:
        candidate = x_api_key
    elif authorization is not None:
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            candidate = parts[1]
        else:
            raise_api_error(
                status_code=401,
                error_code="INVALID_API_KEY",
                message="Invalid API key.",
            )

    if candidate is None:
        raise_api_error(
            status_code=401,
            error_code="MISSING_API_KEY",
            message="Missing API key.",
        )

    api_key = candidate.strip()
    if not api_key:
        raise_api_error(
            status_code=401,
            error_code="INVALID_API_KEY",
            message="Invalid API key.",
        )
    return api_key


def verify_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> int:
    """
    Verify API Key from X-API-Key header.

    Returns:
        user_id
    """
    api_key = _extract_raw_key(x_api_key=x_api_key)
    user = _lookup_active_user(api_key, include_admin=False)
    if not user:
        raise_api_error(
            status_code=401,
            error_code="INVALID_API_KEY",
            message="Invalid API key.",
        )
    return user["id"]


def verify_gateway_auth(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> int:
    """
    Verify API key from either X-API-Key or OpenAI-standard Authorization: Bearer header.

    Returns:
        user_id
    """
    api_key = _extract_raw_key(x_api_key=x_api_key, authorization=authorization)
    user = _lookup_active_user(api_key)
    if not user:
        raise_api_error(
            status_code=401,
            error_code="INVALID_API_KEY",
            message="Invalid API key.",
        )
    return user["id"]


def verify_admin_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> int:
    """
    Verify admin API key.

    Returns:
        admin user_id
    """
    api_key = _extract_raw_key(x_api_key=x_api_key)
    user = _lookup_active_user(api_key, include_admin=True)
    if not user:
        raise_api_error(
            status_code=401,
            error_code="INVALID_API_KEY",
            message="Invalid API key.",
        )

    if user.get("is_admin") != 1:
        raise_api_error(
            status_code=403,
            error_code="ADMIN_PERMISSION_REQUIRED",
            message="Admin permission is required.",
        )

    return user["id"]
