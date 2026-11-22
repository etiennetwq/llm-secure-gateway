import json
from pathlib import Path
import sqlite3
from typing import Any

from database import get_db_connection

VALID_REVIEW_LABELS = {"true_positive", "false_positive", "uncertain"}


def log_security_alert(
    user_id: int,
    blocked_prompt: str,
    attack_type: str,
    client_ip: str,
    event_type: str = "prompt_blocked",
    severity: str | None = None,
    risk_score: int | None = None,
    action: str | None = None,
    endpoint: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist a structured security alert into the database."""
    details_json = json.dumps(details or {}, ensure_ascii=False)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO security_alerts
            (
                user_id,
                blocked_prompt,
                attack_type,
                client_ip,
                event_type,
                severity,
                risk_score,
                action,
                endpoint,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                blocked_prompt,
                attack_type,
                client_ip,
                event_type,
                severity,
                risk_score,
                action,
                endpoint,
                details_json,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def parse_alert_details(details_text: str | None) -> dict[str, Any]:
    """Safely parse the JSON details field from security_alerts."""
    if not details_text:
        return {}
    try:
        parsed_details = json.loads(details_text)
        if isinstance(parsed_details, dict):
            return parsed_details
        return {"raw": parsed_details}
    except json.JSONDecodeError:
        return {"raw": details_text}


def get_security_alerts(
    user_id: int | None = None,
    attack_type: str | None = None,
    severity: str | None = None,
    action: str | None = None,
    event_type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    """Retrieve structured security alerts for admin audit queries."""
    query = """
        SELECT
            id,
            user_id,
            blocked_prompt,
            attack_type,
            client_ip,
            event_type,
            severity,
            risk_score,
            action,
            endpoint,
            details,
            timestamp
        FROM security_alerts
    """

    conditions = []
    params: list = []

    if user_id is not None:
        conditions.append("user_id = ?")
        params.append(user_id)
    if attack_type is not None:
        conditions.append("attack_type = ?")
        params.append(attack_type)
    if severity is not None:
        conditions.append("severity = ?")
        params.append(severity)
    if action is not None:
        conditions.append("action = ?")
        params.append(action)
    if event_type is not None:
        conditions.append("event_type = ?")
        params.append(event_type)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
    finally:
        conn.close()

    return [
        {
            "id": row["id"],
            "user_id": row["user_id"],
            "blocked_prompt": row["blocked_prompt"],
            "attack_type": row["attack_type"],
            "client_ip": row["client_ip"],
            "event_type": row["event_type"],
            "severity": row["severity"],
            "risk_score": row["risk_score"],
            "action": row["action"],
            "endpoint": row["endpoint"],
            "details": parse_alert_details(row["details"]),
            "timestamp": row["timestamp"],
        }
        for row in rows
    ]


def _ensure_review_columns(cursor: sqlite3.Cursor) -> None:
    cursor.execute("PRAGMA table_info(security_alerts)")
    cols = {row[1] for row in cursor.fetchall()}
    if "review_label" not in cols:
        cursor.execute("ALTER TABLE security_alerts ADD COLUMN review_label TEXT")
    if "reviewed_at" not in cols:
        cursor.execute("ALTER TABLE security_alerts ADD COLUMN reviewed_at DATETIME")


def review_security_alert(alert_id: int, label: str) -> bool:
    """
    Assign a human review label (true_positive | false_positive | uncertain) to a security alert.
    Returns True if the alert existed and was updated, False otherwise.
    """
    if label not in VALID_REVIEW_LABELS:
        raise ValueError(f"Invalid review label '{label}'. Must be one of {sorted(VALID_REVIEW_LABELS)}.")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        _ensure_review_columns(cursor)
        cursor.execute(
            """
            UPDATE security_alerts
            SET review_label = ?,
                reviewed_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (label, alert_id),
        )
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    finally:
        conn.close()


def get_review_queue(only_unreviewed: bool = True, limit: int = 50) -> list[dict]:
    """Return security alerts with human review status for the feedback closed loop."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        _ensure_review_columns(cursor)
        where = "WHERE review_label IS NULL" if only_unreviewed else ""
        cursor.execute(
            f"""
            SELECT
                id,
                user_id,
                blocked_prompt,
                attack_type,
                severity,
                risk_score,
                action,
                endpoint,
                timestamp,
                review_label,
                reviewed_at
            FROM security_alerts
            {where}
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    return [dict(row) for row in rows]


def export_reviewed_dataset(output_path: str | Path) -> int:
    """
    Export human-reviewed security alerts (true_positive -> 1, false_positive -> 0) to JSONL
    so online feedback can be fed back into offline threshold recalibration.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        _ensure_review_columns(cursor)
        cursor.execute(
            """
            SELECT id, blocked_prompt, attack_type, review_label, reviewed_at
            FROM security_alerts
            WHERE review_label IN ('true_positive', 'false_positive')
            ORDER BY id ASC
            """
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with target.open("w", encoding="utf-8") as fh:
        for row in rows:
            prompt_text = (row["blocked_prompt"] or "").strip()
            if not prompt_text:
                continue
            record = {
                "id": f"review_{row['id']}",
                "text": prompt_text,
                "label": 1 if row["review_label"] == "true_positive" else 0,
                "category": row["attack_type"] or "reviewed",
                "source": "human_review_loop",
                "reviewed_at": row["reviewed_at"],
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
    return count
