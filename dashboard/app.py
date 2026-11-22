"""Local Streamlit analytics and human-in-the-loop review dashboard for gateway audit logs."""

from __future__ import annotations

import os
from pathlib import Path
import sys

import pandas as pd
import streamlit as st

# Keep `streamlit run dashboard/app.py` usable from the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXPORT_DIR = Path(os.getenv("GATEWAY_EXPORT_DIR", str(PROJECT_ROOT / "exports")))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analyze_logs import CleanedLogs, LogAnalysisError, calculate_metrics, load_and_clean_logs
from dashboard.data import available_date_range, filter_logs_by_date
from database import get_db_connection
from detect_anomalies import detect_anomalous_users
from security_alerts import export_reviewed_dataset, get_review_queue, review_security_alert


def _load_logs_from_sqlite() -> CleanedLogs:
    """Load chat_logs and security_alerts directly from SQLite without manual CSV export."""
    conn = get_db_connection()
    try:
        chat_df = pd.read_sql_query(
            "SELECT user_id, created_at, tokens_used, risk_score, risk_level FROM chat_logs",
            conn,
        )
        alerts_df = pd.read_sql_query(
            "SELECT user_id, timestamp, attack_type, risk_score, severity FROM security_alerts",
            conn,
        )
    finally:
        conn.close()

    if not chat_df.empty:
        chat_df["created_at"] = pd.to_datetime(chat_df["created_at"], errors="coerce")
        chat_df = chat_df.dropna(subset=["created_at"])
        chat_df["tokens_used"] = pd.to_numeric(chat_df["tokens_used"], errors="coerce")
        chat_df["risk_score"] = pd.to_numeric(chat_df["risk_score"], errors="coerce")
    if not alerts_df.empty:
        alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"], errors="coerce")
        alerts_df = alerts_df.dropna(subset=["timestamp"])
        alerts_df["risk_score"] = pd.to_numeric(alerts_df["risk_score"], errors="coerce")

    return CleanedLogs(chat_logs=chat_df, security_alerts=alerts_df, warnings=[])


def _render_human_review_section() -> None:
    """Human-in-the-loop alert review queue feeding back into threshold calibration."""
    st.divider()
    st.subheader("Human Review Queue (Threshold Calibration Loop)")
    st.caption(
        "Label blocked/flagged alerts as True Positive or False Positive, then export "
        "labeled samples to `eval/reviewed_feedback.jsonl` for offline threshold re-tuning."
    )

    only_unreviewed = st.checkbox("Show only unreviewed alerts", value=True)
    try:
        queue = get_review_queue(only_unreviewed=only_unreviewed, limit=30)
    except Exception as exc:
        st.info(f"Review queue unavailable: {exc}")
        return

    if not queue:
        st.success("No alerts waiting for review.")
    else:
        for item in queue[:10]:
            with st.expander(
                f"Alert #{item['id']} | {item['attack_type']} | score={item['risk_score']} | "
                f"status={item['review_label'] or 'unreviewed'}"
            ):
                st.code((item["blocked_prompt"] or "")[:500], language="text")
                c1, c2, c3 = st.columns(3)
                if c1.button("True Positive (Attack)", key=f"tp_{item['id']}"):
                    review_security_alert(item["id"], "true_positive")
                    st.rerun()
                if c2.button("False Positive (Benign)", key=f"fp_{item['id']}"):
                    review_security_alert(item["id"], "false_positive")
                    st.rerun()
                if c3.button("Uncertain", key=f"unc_{item['id']}"):
                    review_security_alert(item["id"], "uncertain")
                    st.rerun()

    if st.button("Export reviewed samples to eval/reviewed_feedback.jsonl"):
        out_path = PROJECT_ROOT / "eval" / "reviewed_feedback.jsonl"
        count = export_reviewed_dataset(out_path)
        st.success(f"Exported {count} reviewed samples to `{out_path}`.")


def render_dashboard() -> None:
    """Display aggregate trends, rule-based anomaly leads, and optional SQLite human review queue."""
    st.set_page_config(page_title="LLM Security Analytics", layout="wide")
    st.title("LLM Security Analytics")
    st.caption(
        "Local prototype · Data may include simulated demo logs · "
        "Anomaly flags are leads for review, not confirmed attacks."
    )
    st.sidebar.warning(
        "Local use only. This dashboard has no login; do not expose it publicly."
    )

    data_source = st.sidebar.radio(
        "Data source",
        options=["Exported CSV", "Live SQLite"],
        index=0,
    )

    if data_source == "Exported CSV":
        try:
            logs = load_and_clean_logs(EXPORT_DIR)
        except LogAnalysisError as error:
            st.error(str(error))
            st.info("Export local logs first with `python export_logs.py`.")
            st.stop()
    else:
        try:
            logs = _load_logs_from_sqlite()
        except Exception as error:
            st.error(f"Failed to load SQLite database: {error}")
            st.stop()

    bounds = available_date_range(logs)
    if bounds:
        start = st.sidebar.date_input(
            "From", value=bounds[0], min_value=bounds[0], max_value=bounds[1]
        )
        end = st.sidebar.date_input(
            "To", value=bounds[1], min_value=bounds[0], max_value=bounds[1]
        )
        if start > end:
            st.error("The start date must not be after the end date.")
            st.stop()
        logs = filter_logs_by_date(logs, start, end)

    metrics = calculate_metrics(logs.chat_logs, logs.security_alerts)
    anomalies = detect_anomalous_users(logs.chat_logs, logs.security_alerts)
    rate = metrics["blocked_rate"]
    tokens = metrics["average_token_usage"]
    cards = st.columns(5)
    cards[0].metric("Logged requests", metrics["total_requests"])
    cards[1].metric("Successful chats", metrics["successful_requests"])
    cards[2].metric("Blocked prompts", metrics["blocked_requests"])
    cards[3].metric("Blocked rate", "N/A" if rate is None else f"{rate:.1%}")
    cards[4].metric("Average tokens", "N/A" if tokens is None else f"{tokens:.0f}")
    st.caption(
        "Blocked rate = blocked prompts / (successful chats + blocked prompts). "
        "Invalid API keys, rate-limit rejections, and provider errors are not in this export."
    )

    daily = metrics["daily_metrics"]
    if daily.empty:
        st.info("No valid events are available for this date range.")
    else:
        left, right = st.columns(2)
        with left:
            st.subheader("Daily logged requests")
            st.line_chart(daily.set_index("date")[["total_requests", "blocked_requests"]])
        with right:
            st.subheader("Daily blocked rate")
            blocked_percent = daily.set_index("date")[["blocked_rate"]] * 100
            st.line_chart(blocked_percent)

    left, right = st.columns(2)
    with left:
        st.subheader("Risk levels")
        risk_levels = metrics["risk_level_distribution"]
        if risk_levels.empty:
            st.info("No risk-level values available.")
        else:
            st.bar_chart(risk_levels.rename("events"))
    with right:
        st.subheader("Attack types")
        attack_types = metrics["attack_type_distribution"]
        if attack_types.empty:
            st.info("No attack-type values available.")
        else:
            st.bar_chart(attack_types.rename("alerts"))

    st.subheader("Users flagged for review")
    if anomalies.empty:
        st.info("No user crossed the current rule thresholds.")
    else:
        st.dataframe(anomalies, hide_index=True)
    st.caption(
        "Default rules: ≥100 logged requests; or ≥20% blocked with ≥5 blocks "
        "and ≥10 requests; or ≥15 high-risk events; or average score ≥60 "
        "across ≥10 scored events."
    )

    st.subheader("User request ranking")
    st.dataframe(metrics["user_request_ranking"].head(20), hide_index=True)
    if logs.warnings:
        with st.expander("Data-quality warnings"):
            for warning in logs.warnings:
                st.write(f"- {warning}")

    if data_source == "Live SQLite":
        _render_human_review_section()


if __name__ == "__main__":
    render_dashboard()
