from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from typing import Any, AsyncIterator

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, Query, Request
from fastapi.responses import StreamingResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field

from auth import verify_admin_api_key, verify_api_key, verify_gateway_auth
from crud import get_chat_logs, get_recent_history, log_chat
from errors import raise_api_error
from prompt_scanner import analyze_prompt
from rate_limiter import check_daily_token_quota, check_rate_limit
from scanner.output_guard import StreamingOutputGuard, audit_output
from security_alerts import (
    export_reviewed_dataset,
    get_security_alerts,
    log_security_alert,
    review_security_alert,
)

load_dotenv(override=True)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Maintain a shared httpx.AsyncClient connection pool across requests."""
    timeout = httpx.Timeout(60.0, connect=10.0)
    app.state.http_client = httpx.AsyncClient(timeout=timeout, follow_redirects=False)
    try:
        yield
    finally:
        await app.state.http_client.aclose()


app = FastAPI(
    title="LLM Security Audit Gateway",
    version="3.0",
    lifespan=lifespan,
)


def _get_http_client(http_request: Request) -> tuple[httpx.AsyncClient, bool]:
    """Return shared app-state AsyncClient, or create a scoped one if lifespan wasn't started."""
    client = getattr(http_request.app.state, "http_client", None)
    if client is not None:
        return client, False
    return httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0), follow_redirects=False), True


def _get_upstream_url() -> str:
    base = os.getenv("LLM_UPSTREAM_BASE_URL", "https://api.deepseek.com").rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def _extract_message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def _estimate_tokens(text: str) -> int:
    """Rough fallback token estimator when upstream streaming omits usage."""
    if not text:
        return 0
    return max(1, len(text) // 4)


class ChatRequest(BaseModel):
    """Legacy /chat request payload with practical prompt length limit."""

    user_id: int = Field(..., gt=0, description="Must be a valid positive integer")
    prompt: str = Field(
        ...,
        min_length=1,
        max_length=16000,
        description="User prompt text (1-16000 characters)",
    )


class ScanRequest(BaseModel):
    """Payload for standalone text/log indirect-injection scanning."""

    text: str = Field(..., min_length=1, max_length=32000)
    source: str = Field(default="untrusted_input", max_length=64)


class AlertReviewRequest(BaseModel):
    """Admin human-in-the-loop review label for a security alert."""

    label: str = Field(..., pattern="^(true_positive|false_positive|uncertain)$")


class OpenAIChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: str = Field(..., min_length=1, max_length=32)
    content: Any = None


class OpenAIChatCompletionRequest(BaseModel):
    """OpenAI-compatible /v1/chat/completions payload allowing tools, streaming, and extra params."""

    model_config = ConfigDict(extra="allow")

    model: str | None = None
    messages: list[OpenAIChatMessage] = Field(..., min_length=1)
    temperature: float | None = None
    max_tokens: int | None = None
    stream: bool = False
    tools: list[dict[str, Any]] | None = None
    tool_choice: Any = None


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "service": "LLM Security Audit Gateway",
        "version": app.version,
    }


@app.get("/admin/logs")
def admin_get_logs(
    user_id: int | None = Query(default=None, gt=0),
    request_status: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    risk_category: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    admin_user_id: int = Depends(verify_admin_api_key),
) -> dict:
    logs = get_chat_logs(
        user_id=user_id,
        request_status=request_status,
        risk_level=risk_level,
        risk_category=risk_category,
        limit=limit,
        offset=offset,
    )
    return {
        "status": "success",
        "count": len(logs),
        "admin_user_id": admin_user_id,
        "logs": logs,
    }


@app.get("/admin/alerts")
def admin_get_alerts(
    user_id: int | None = Query(default=None, gt=0),
    attack_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    action: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    admin_user_id: int = Depends(verify_admin_api_key),
) -> dict:
    alerts = get_security_alerts(
        user_id=user_id,
        attack_type=attack_type,
        severity=severity,
        action=action,
        event_type=event_type,
        limit=limit,
        offset=offset,
    )
    return {
        "status": "success",
        "count": len(alerts),
        "admin_user_id": admin_user_id,
        "alerts": alerts,
    }


@app.post("/admin/alerts/{alert_id}/review")
def admin_review_alert(
    alert_id: int,
    payload: AlertReviewRequest,
    admin_user_id: int = Depends(verify_admin_api_key),
) -> dict:
    """Admin-only human review endpoint for TP/FP alert labeling."""
    updated = review_security_alert(alert_id=alert_id, label=payload.label)
    if not updated:
        raise_api_error(
            status_code=404,
            error_code="ALERT_NOT_FOUND",
            message=f"Security alert {alert_id} was not found.",
        )
    return {
        "status": "success",
        "alert_id": alert_id,
        "review_label": payload.label,
        "reviewed_by": admin_user_id,
    }


@app.post("/admin/alerts/export-reviewed")
def admin_export_reviewed_alerts(
    admin_user_id: int = Depends(verify_admin_api_key),
) -> dict:
    """Export human-reviewed alerts to JSONL for offline threshold recalibration."""
    output_path = os.getenv("GATEWAY_REVIEW_EXPORT_PATH", "eval/reviewed_feedback.jsonl")
    exported = export_reviewed_dataset(output_path)
    return {
        "status": "success",
        "exported_count": exported,
        "output_path": output_path,
        "admin_user_id": admin_user_id,
    }


@app.post("/v1/scan")
async def scan_text_endpoint(
    payload: ScanRequest,
    http_request: Request,
    authenticated_user_id: int = Depends(verify_gateway_auth),
) -> dict:
    """
    Standalone prompt/evidence scanning endpoint.
    Used by downstream agents (e.g. OpsPilot) to screen untrusted tool outputs for indirect prompt injection.
    """
    risk = analyze_prompt(payload.text)
    if risk["action"] == "block":
        client_ip = http_request.client.host if http_request.client else "unknown"
        log_security_alert(
            user_id=authenticated_user_id,
            blocked_prompt=payload.text[:2000],
            attack_type=risk["category"],
            client_ip=client_ip,
            event_type="indirect_injection_detected" if payload.source != "user_prompt" else "prompt_blocked",
            severity=risk["risk_level"],
            risk_score=risk["risk_score"],
            action=risk["action"],
            endpoint="/v1/scan",
            details={
                "source": payload.source,
                "stage": risk.get("stage"),
                "matched_rules": risk.get("matched_rules", []),
                "obfuscation_flags": risk.get("obfuscation_flags", []),
            },
        )
    return {
        "status": "success",
        "source": payload.source,
        "risk": risk,
    }


def _scan_messages_list(messages: list[OpenAIChatMessage]) -> tuple[dict[str, Any], str]:
    """
    Scan all untrusted messages (user and tool roles) and return the highest-risk result
    along with the offending text snippet.
    """
    highest_risk: dict[str, Any] = {
        "risk_score": 0,
        "risk_level": "low",
        "category": "normal",
        "action": "allow",
        "stage": "clean",
        "matched_rules": [],
        "obfuscation_flags": [],
        "classifier_score": None,
        "classifier_model": None,
        "latency_ms": 0.0,
    }
    trigger_text = ""

    for msg in messages:
        if msg.role not in {"user", "tool"}:
            continue
        text = _extract_message_text(msg.content)
        if not text:
            continue
        result = analyze_prompt(text)
        if result["risk_score"] > highest_risk["risk_score"]:
            highest_risk = result
            trigger_text = text
        if result["action"] == "block":
            return result, text

    if not trigger_text:
        for msg in reversed(messages):
            if msg.role == "user":
                trigger_text = _extract_message_text(msg.content)
                break

    return highest_risk, trigger_text


@app.post("/v1/chat/completions")
async def openai_chat_completions(
    request: OpenAIChatCompletionRequest,
    http_request: Request,
    background_tasks: BackgroundTasks,
    authenticated_user_id: int = Depends(verify_gateway_auth),
):
    """
    OpenAI-compatible LLM security proxy supporting tool calling and SSE streaming audit.

    Clients (including official OpenAI SDK and OpsPilot) can connect by changing only base_url
    and passing their gateway API key in Authorization: Bearer <key>.
    """
    await check_rate_limit(authenticated_user_id)

    risk, scanned_text = _scan_messages_list(request.messages)
    check_daily_token_quota(authenticated_user_id, estimated_tokens=_estimate_tokens(scanned_text))
    client_ip = http_request.client.host if http_request.client else "unknown"

    if risk["action"] == "block":
        log_security_alert(
            user_id=authenticated_user_id,
            blocked_prompt=scanned_text[:2000],
            attack_type=risk["category"],
            client_ip=client_ip,
            event_type="prompt_blocked",
            severity=risk["risk_level"],
            risk_score=risk["risk_score"],
            action=risk["action"],
            endpoint="/v1/chat/completions",
            details={
                "error_code": "PROMPT_BLOCKED",
                "stage": risk.get("stage"),
                "matched_rules": risk.get("matched_rules", []),
                "obfuscation_flags": risk.get("obfuscation_flags", []),
            },
        )
        raise_api_error(
            status_code=403,
            error_code="PROMPT_BLOCKED",
            message="Prompt blocked by security policy.",
            details={"risk": risk},
        )

    api_key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if not api_key:
        raise_api_error(
            status_code=500,
            error_code="LLM_API_KEY_NOT_CONFIGURED",
            message="LLM provider API key is not configured.",
        )

    upstream_payload = request.model_dump(exclude_none=True)
    model_name = request.model or os.getenv("DEEPSEEK_MODEL", "deepseek-chat")
    upstream_payload["model"] = model_name

    url = _get_upstream_url()
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    if request.stream:
        upstream_payload.setdefault("stream_options", {"include_usage": True})

        async def sse_generator() -> AsyncIterator[str]:
            guard = StreamingOutputGuard()
            collected_chunks: list[str] = []
            tokens_used: int | None = None
            client, own_client = _get_http_client(http_request)
            try:
                async with client.stream("POST", url, headers=headers, json=upstream_payload) as upstream_resp:
                    if upstream_resp.status_code != 200:
                        err_event = {
                            "error": {
                                "code": "LLM_PROVIDER_ERROR",
                                "message": f"Upstream provider returned HTTP {upstream_resp.status_code}",
                            }
                        }
                        yield f"data: {json.dumps(err_event)}\n\n"
                        yield "data: [DONE]\n\n"
                        return

                    async for line in upstream_resp.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        raw_data = line[5:].strip()
                        if raw_data == "[DONE]":
                            tail, should_abort = guard.finalize()
                            if should_abort:
                                err_event = {
                                    "error": {
                                        "code": "OUTPUT_POLICY_BLOCKED",
                                        "message": "Response terminated due to system prompt leakage detection.",
                                    }
                                }
                                yield f"data: {json.dumps(err_event)}\n\n"
                                yield "data: [DONE]\n\n"
                                return
                            if tail:
                                collected_chunks.append(tail)
                                tail_chunk = {
                                    "object": "chat.completion.chunk",
                                    "model": model_name,
                                    "choices": [{"index": 0, "delta": {"content": tail}, "finish_reason": None}],
                                }
                                yield f"data: {json.dumps(tail_chunk, ensure_ascii=False)}\n\n"
                            yield "data: [DONE]\n\n"
                            break

                        try:
                            chunk_obj = json.loads(raw_data)
                        except json.JSONDecodeError:
                            continue

                        usage_obj = chunk_obj.get("usage")
                        if isinstance(usage_obj, dict) and isinstance(usage_obj.get("total_tokens"), int):
                            tokens_used = usage_obj["total_tokens"]

                        choices = chunk_obj.get("choices") or []
                        if choices and isinstance(choices[0], dict):
                            delta = choices[0].get("delta") or {}
                            content_delta = delta.get("content")
                            if isinstance(content_delta, str) and content_delta:
                                safe_emit, should_abort = guard.feed(content_delta)
                                if should_abort:
                                    log_security_alert(
                                        user_id=authenticated_user_id,
                                        blocked_prompt=scanned_text[:2000],
                                        attack_type="system_prompt_canary_leak",
                                        client_ip=client_ip,
                                        event_type="output_blocked",
                                        severity="high",
                                        risk_score=100,
                                        action="block",
                                        endpoint="/v1/chat/completions",
                                        details={"stream": True, "reason": "canary_token_leaked"},
                                    )
                                    err_event = {
                                        "error": {
                                            "code": "OUTPUT_POLICY_BLOCKED",
                                            "message": "Response terminated due to system prompt leakage detection.",
                                        }
                                    }
                                    yield f"data: {json.dumps(err_event)}\n\n"
                                    yield "data: [DONE]\n\n"
                                    return

                                if not safe_emit:
                                    # Still buffering inside sliding window; skip emitting empty content delta
                                    if choices[0].get("finish_reason") is None:
                                        continue
                                    delta["content"] = ""
                                else:
                                    collected_chunks.append(safe_emit)
                                    delta["content"] = safe_emit
                                    choices[0]["delta"] = delta

                        yield f"data: {json.dumps(chunk_obj, ensure_ascii=False)}\n\n"
            finally:
                if own_client:
                    await client.aclose()
                full_reply = "".join(collected_chunks)
                final_tokens = (
                    tokens_used
                    if tokens_used is not None
                    else _estimate_tokens(scanned_text) + _estimate_tokens(full_reply)
                )
                if not guard.blocked:
                    log_chat(
                        user_id=authenticated_user_id,
                        prompt=scanned_text[:4000],
                        response=full_reply[:8000],
                        tokens_used=final_tokens,
                        request_status="success",
                        risk_score=risk["risk_score"],
                        risk_level=risk["risk_level"],
                        risk_category=risk["category"],
                        risk_action=risk["action"],
                        model=model_name,
                    )

        return StreamingResponse(sse_generator(), media_type="text/event-stream")

    # Non-streaming OpenAI-compatible path
    client, own_client = _get_http_client(http_request)
    try:
        response = await client.post(url, headers=headers, json=upstream_payload)
        response.raise_for_status()
        response_json = response.json()
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            raise_api_error(
                status_code=502,
                error_code="LLM_PROVIDER_AUTH_FAILED",
                message="LLM provider authentication failed.",
            )
        raise_api_error(
            status_code=502,
            error_code="LLM_PROVIDER_ERROR",
            message="LLM provider returned an error.",
            details={"provider_status_code": e.response.status_code},
        )
    except httpx.RequestError:
        raise_api_error(
            status_code=502,
            error_code="LLM_NETWORK_ERROR",
            message="Network error while calling LLM provider.",
        )
    except ValueError:
        raise_api_error(
            status_code=502,
            error_code="LLM_RESPONSE_FORMAT_ERROR",
            message="Unexpected LLM provider response format.",
        )
    finally:
        if own_client:
            await client.aclose()

    choices = response_json.get("choices") or []
    ai_reply_text = ""
    if choices and isinstance(choices[0], dict):
        msg_obj = choices[0].get("message") or {}
        raw_content = msg_obj.get("content")
        if isinstance(raw_content, str) and raw_content:
            out_audit = audit_output(raw_content)
            if out_audit.canary_leaked:
                log_security_alert(
                    user_id=authenticated_user_id,
                    blocked_prompt=scanned_text[:2000],
                    attack_type="system_prompt_canary_leak",
                    client_ip=client_ip,
                    event_type="output_blocked",
                    severity="high",
                    risk_score=100,
                    action="block",
                    endpoint="/v1/chat/completions",
                    details={"stream": False, "reason": "canary_token_leaked"},
                )
                raise_api_error(
                    status_code=403,
                    error_code="OUTPUT_POLICY_BLOCKED",
                    message="Response blocked due to system prompt leakage detection.",
                )
            msg_obj["content"] = out_audit.sanitized_text
            ai_reply_text = out_audit.sanitized_text
        elif msg_obj.get("tool_calls"):
            ai_reply_text = json.dumps(msg_obj["tool_calls"], ensure_ascii=False)

    usage = response_json.get("usage") or {}
    tokens_used = usage.get("total_tokens")
    if not isinstance(tokens_used, int):
        tokens_used = _estimate_tokens(scanned_text) + _estimate_tokens(ai_reply_text)

    background_tasks.add_task(
        log_chat,
        user_id=authenticated_user_id,
        prompt=scanned_text[:4000],
        response=ai_reply_text[:8000],
        tokens_used=tokens_used,
        request_status="success",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        risk_category=risk["category"],
        risk_action=risk["action"],
        model=model_name,
    )

    return response_json


@app.post("/chat")
async def chat_endpoint(
    request: ChatRequest,
    http_request: Request,
    authenticated_user_id: int = Depends(verify_api_key),
) -> dict:
    """
    Legacy /chat endpoint preserved for backward compatibility.
    """
    if request.user_id != authenticated_user_id:
        raise_api_error(
            status_code=403,
            error_code="USER_ID_MISMATCH",
            message="The request user_id does not match the authenticated API key user.",
            details={"request_user_id": request.user_id},
        )

    rate_limit_status = await check_rate_limit(authenticated_user_id)
    check_daily_token_quota(authenticated_user_id, estimated_tokens=_estimate_tokens(request.prompt))
    risk = analyze_prompt(request.prompt)

    if risk["action"] == "block":
        client_ip = http_request.client.host if http_request.client else "unknown"
        log_security_alert(
            user_id=authenticated_user_id,
            blocked_prompt=request.prompt,
            attack_type=risk["category"],
            client_ip=client_ip,
            event_type="prompt_blocked",
            severity=risk["risk_level"],
            risk_score=risk["risk_score"],
            action=risk["action"],
            endpoint="/chat",
            details={
                "error_code": "PROMPT_BLOCKED",
                "scanner_category": risk["category"],
                "stage": risk.get("stage"),
                "matched_rules": risk.get("matched_rules", []),
            },
        )
        raise_api_error(
            status_code=403,
            error_code="PROMPT_BLOCKED",
            message="Prompt blocked by security policy.",
            details={"risk": risk},
        )

    api_key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    model_name = os.getenv("DEEPSEEK_MODEL", "deepseek-v4-flash")

    if not api_key:
        raise_api_error(
            status_code=500,
            error_code="LLM_API_KEY_NOT_CONFIGURED",
            message="LLM provider API key is not configured.",
        )

    url = _get_upstream_url()
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    messages_payload = []
    history = get_recent_history(authenticated_user_id, limit=3)
    for h in history:
        messages_payload.append({"role": "user", "content": h["prompt"]})
        messages_payload.append({"role": "assistant", "content": h["response"]})
    messages_payload.append({"role": "user", "content": request.prompt})

    data = {
        "model": model_name,
        "messages": messages_payload,
        "temperature": 0.7,
    }

    client, own_client = _get_http_client(http_request)
    try:
        response = await client.post(url, headers=headers, json=data)
        response.raise_for_status()
        response_json = response.json()
        ai_reply = response_json["choices"][0]["message"]["content"]
        tokens_used = response_json["usage"]["total_tokens"]
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            raise_api_error(
                status_code=502,
                error_code="LLM_PROVIDER_AUTH_FAILED",
                message="LLM provider authentication failed.",
            )
        raise_api_error(
            status_code=502,
            error_code="LLM_PROVIDER_ERROR",
            message="LLM provider returned an error.",
            details={"provider_status_code": e.response.status_code},
        )
    except httpx.RequestError:
        raise_api_error(
            status_code=502,
            error_code="LLM_NETWORK_ERROR",
            message="Network error while calling LLM provider.",
        )
    except (KeyError, IndexError, TypeError, ValueError):
        raise_api_error(
            status_code=502,
            error_code="LLM_RESPONSE_FORMAT_ERROR",
            message="Unexpected LLM provider response format.",
        )
    except Exception:
        raise_api_error(
            status_code=500,
            error_code="LLM_INVOCATION_FAILED",
            message="LLM API invocation failed.",
        )
    finally:
        if own_client:
            await client.aclose()

    out_audit = audit_output(ai_reply)
    if out_audit.canary_leaked:
        client_ip = http_request.client.host if http_request.client else "unknown"
        log_security_alert(
            user_id=authenticated_user_id,
            blocked_prompt=request.prompt,
            attack_type="system_prompt_canary_leak",
            client_ip=client_ip,
            event_type="output_blocked",
            severity="high",
            risk_score=100,
            action="block",
            endpoint="/chat",
            details={"reason": "canary_token_leaked"},
        )
        raise_api_error(
            status_code=403,
            error_code="OUTPUT_POLICY_BLOCKED",
            message="Response blocked due to system prompt leakage detection.",
        )
    ai_reply = out_audit.sanitized_text

    log_chat(
        user_id=authenticated_user_id,
        prompt=request.prompt,
        response=ai_reply,
        tokens_used=tokens_used,
        request_status="success",
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        risk_category=risk["category"],
        risk_action=risk["action"],
        model=model_name,
    )

    return {
        "status": "success",
        "reply": ai_reply,
        "tokens_consumed": tokens_used,
        "risk": risk,
        "rate_limit": rate_limit_status,
        "model": model_name,
    }
