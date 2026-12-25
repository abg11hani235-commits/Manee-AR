"""OpenAI-compatible FastAPI Guardrails Proxy for Manee (مَنيع)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from manee import __version__
from manee.dashboard import load_dashboard_html
from manee.guardrails.injection import GuardrailAction, GuardrailVerdict
from manee.pii.vault import BaseVaultStore, StreamDeanonymizer
from manee.proxy.audit import (
    AuditAction,
    AuditEvent,
    AuditSummary,
    BaseAuditStore,
    InMemoryAuditStore,
    SQLiteAuditStore,
    build_masked_preview,
    redact_session_id,
)
from manee.proxy.metrics import ManeeMetrics
from manee.sdk import ManeeGuard


def _parse_cors_origins() -> list[str]:
    raw = os.getenv("MANEE_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").strip()
    if not raw:
        return ["http://localhost:3000", "http://127.0.0.1:3000"]
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def _parse_api_keys() -> list[str]:
    raw = os.getenv("MANEE_API_KEYS", "").strip()
    if not raw:
        return []
    return [k.strip() for k in raw.split(",") if k.strip()]


def _derive_client_id(api_key: str) -> str:
    """Derive a deterministic tenant/client namespace identifier from an API key."""
    return hashlib.sha256(f"manee:client:{api_key}".encode()).hexdigest()[:16]


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        token = parts[1].strip()
        return token or None
    return None


def _vault_session_key(client_id: str, session_id: str) -> str:
    """Bind a vault session strictly to the authenticated client namespace."""
    return f"{client_id}:{session_id}"


class ProxySettings(BaseModel):
    """Runtime configuration for the Manee OpenAI-compatible Guardrails Proxy."""

    model_config = ConfigDict(frozen=True)

    upstream_base_url: str = Field(
        default_factory=lambda: os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1").strip()
    )
    upstream_api_key: str = Field(
        default_factory=lambda: os.getenv("UPSTREAM_API_KEY", "").strip()
    )
    upstream_default_model: str = Field(
        default_factory=lambda: os.getenv("UPSTREAM_DEFAULT_MODEL", "").strip()
    )
    api_keys: list[str] = Field(default_factory=_parse_api_keys)
    upstream_timeout_seconds: float = Field(
        default_factory=lambda: float(os.getenv("MANEE_UPSTREAM_TIMEOUT", "60.0"))
    )
    redis_url: str | None = Field(
        default_factory=lambda: os.getenv("MANEE_REDIS_URL", "").strip() or None
    )
    audit_db_path: str | None = Field(
        default_factory=lambda: os.getenv("MANEE_AUDIT_DB_PATH", "").strip() or None
    )
    block_threshold: float = Field(
        default_factory=lambda: float(os.getenv("MANEE_BLOCK_THRESHOLD", "0.60"))
    )
    vault_ttl_seconds: float = Field(
        default_factory=lambda: float(os.getenv("MANEE_VAULT_TTL_SECONDS", "3600.0"))
    )
    cors_origins: list[str] = Field(default_factory=_parse_cors_origins)


class GuardScanRequest(BaseModel):
    """Request schema for `POST /v1/guard/scan`."""

    text: str = Field(..., description="Input Arabic, Arabizi, or mixed prompt to scan & protect.")
    session_id: str | None = Field(
        default=None,
        description="Optional vault session ID for deterministic token reuse.",
    )
    include_rehydration_preview: bool = Field(
        default=False,
        description="When True and allowed, simulate a masked LLM reply and restore it via StreamDeanonymizer.",
    )


class GuardScanEntity(BaseModel):
    """Redacted entity metadata returned by `POST /v1/guard/scan` (no plaintext PII)."""

    token: str
    entity_type: str
    start: int
    end: int
    confidence: float
    detector: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class GuardScanResponse(BaseModel):
    """Response schema for `POST /v1/guard/scan`."""

    session_id: str
    allowed: bool
    action: AuditAction
    risk_score: float
    matched_categories: list[str]
    dialect_hint: str
    masked_text: str
    pii_count: int
    entities: list[GuardScanEntity]
    latency_ms: float
    simulated_llm_masked_reply: str | None = None
    rehydrated_preview: str | None = None


def _upstream_completions_url(base_url: str) -> str:
    """Resolve an OpenAI-compatible chat completions URL across OpenAI, Google AI, Vertex AI, and gateways."""
    cleaned = base_url.rstrip("/")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    if cleaned.endswith(("/v1", "/openai", "/openapi", "/v1beta")):
        return f"{cleaned}/chat/completions"
    return f"{cleaned}/v1/chat/completions"


_UNTRUSTED_ROLES: frozenset[str] = frozenset({"user", "tool", "function"})


def _extract_untrusted_texts(messages: list[dict[str, Any]]) -> list[str]:
    """Extract text content from untrusted roles (user, tool, function), excluding trusted system prompts."""
    texts: list[str] = []
    for msg in messages:
        if msg.get("role") not in _UNTRUSTED_ROLES:
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            texts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    for key in ("text", "input_text"):
                        txt = block.get(key)
                        if isinstance(txt, str) and txt.strip():
                            texts.append(txt)
                elif isinstance(block, str) and block.strip():
                    texts.append(block)
    return texts


def _scan_untrusted_messages(guard: ManeeGuard, texts: list[str]) -> GuardrailVerdict:
    """Scan each untrusted message individually and return the highest-risk verdict."""
    if not texts:
        return guard.scan_injection("")
    worst = guard.scan_injection(texts[0])
    for txt in texts[1:]:
        verdict = guard.scan_injection(txt)
        if (not verdict.allowed and worst.allowed) or (verdict.risk_score > worst.risk_score):
            worst = verdict
    return worst


async def _anonymize_json_value(
    guard: ManeeGuard,
    value: Any,
    *,
    session_id: str,
    entity_counts: Counter[str],
) -> Any:
    """Recursively anonymize all string values inside a decoded JSON structure."""
    if isinstance(value, str):
        res = await guard.aprotect(value, session_id=session_id)
        for red in res.redactions:
            entity_counts[red.entity_type.value] += 1
        return res.anonymized_text
    if isinstance(value, list):
        return [
            await _anonymize_json_value(
                guard, item, session_id=session_id, entity_counts=entity_counts
            )
            for item in value
        ]
    if isinstance(value, dict):
        return {
            k: await _anonymize_json_value(
                guard, v, session_id=session_id, entity_counts=entity_counts
            )
            for k, v in value.items()
        }
    return value


async def _anonymize_json_arguments(
    guard: ManeeGuard,
    raw_arguments: str,
    *,
    session_id: str,
    entity_counts: Counter[str],
) -> str:
    """Anonymize PII inside JSON-encoded tool arguments while keeping valid JSON."""
    try:
        parsed = json.loads(raw_arguments)
    except json.JSONDecodeError:
        res = await guard.aprotect(raw_arguments, session_id=session_id)
        for red in res.redactions:
            entity_counts[red.entity_type.value] += 1
        return res.anonymized_text

    sanitized = await _anonymize_json_value(
        guard, parsed, session_id=session_id, entity_counts=entity_counts
    )
    return json.dumps(sanitized, ensure_ascii=False)


async def _deanonymize_json_value(
    guard: ManeeGuard,
    value: Any,
    *,
    session_id: str,
) -> Any:
    """Recursively restore placeholder tokens inside a decoded JSON structure."""
    if isinstance(value, str):
        return await guard.arestore(value, session_id=session_id)
    if isinstance(value, list):
        return [
            await _deanonymize_json_value(guard, item, session_id=session_id)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            k: await _deanonymize_json_value(guard, v, session_id=session_id)
            for k, v in value.items()
        }
    return value


async def _deanonymize_json_arguments(
    guard: ManeeGuard,
    raw_arguments: str,
    *,
    session_id: str,
) -> str:
    """Restore placeholders inside JSON tool arguments while preserving valid JSON escaping."""
    if "<" not in raw_arguments:
        return raw_arguments
    try:
        parsed = json.loads(raw_arguments)
    except json.JSONDecodeError:
        return await guard.vault._vault.adeanonymize(
            raw_arguments, session_id=session_id, json_escape_values=True
        )
    restored = await _deanonymize_json_value(guard, parsed, session_id=session_id)
    return json.dumps(restored, ensure_ascii=False)


async def _anonymize_messages(
    guard: ManeeGuard,
    messages: list[dict[str, Any]],
    *,
    session_id: str,
) -> tuple[list[dict[str, Any]], Counter[str], list[str]]:
    """Anonymize all free-text fields across chat messages (content, name, tool_calls) without mutating inputs."""
    sanitized_messages: list[dict[str, Any]] = []
    entity_counts: Counter[str] = Counter()
    masked_user_snippets: list[str] = []

    for msg in messages:
        msg_copy = dict(msg)
        content = msg_copy.get("content")
        role = msg_copy.get("role")

        if isinstance(msg_copy.get("name"), str):
            res_name = await guard.aprotect(msg_copy["name"], session_id=session_id)
            msg_copy["name"] = res_name.anonymized_text
            for red in res_name.redactions:
                entity_counts[red.entity_type.value] += 1

        if isinstance(content, str):
            res = await guard.aprotect(content, session_id=session_id)
            msg_copy["content"] = res.anonymized_text
            for red in res.redactions:
                entity_counts[red.entity_type.value] += 1
            if role == "user":
                masked_user_snippets.append(res.anonymized_text)
        elif isinstance(content, list):
            new_blocks: list[Any] = []
            for block in content:
                if isinstance(block, dict):
                    block_copy = dict(block)
                    if block_copy.get("type") == "image_url":
                        new_blocks.append(block_copy)
                        continue
                    for bkey, bval in list(block_copy.items()):
                        if bkey == "type":
                            continue
                        if isinstance(bval, str):
                            res = await guard.aprotect(bval, session_id=session_id)
                            block_copy[bkey] = res.anonymized_text
                            for red in res.redactions:
                                entity_counts[red.entity_type.value] += 1
                            if role == "user" and bkey in {"text", "input_text"}:
                                masked_user_snippets.append(res.anonymized_text)
                        elif isinstance(bval, (dict, list)):
                            block_copy[bkey] = await _anonymize_json_value(
                                guard, bval, session_id=session_id, entity_counts=entity_counts
                            )
                    new_blocks.append(block_copy)
                elif isinstance(block, str):
                    res = await guard.aprotect(block, session_id=session_id)
                    for red in res.redactions:
                        entity_counts[red.entity_type.value] += 1
                    new_blocks.append(res.anonymized_text)
                    if role == "user":
                        masked_user_snippets.append(res.anonymized_text)
                else:
                    new_blocks.append(block)
            msg_copy["content"] = new_blocks

        tool_calls = msg_copy.get("tool_calls")
        if isinstance(tool_calls, list):
            new_tool_calls: list[Any] = []
            for tc in tool_calls:
                if isinstance(tc, dict):
                    tc_copy = dict(tc)
                    fn = tc_copy.get("function")
                    if isinstance(fn, dict):
                        fn_copy = dict(fn)
                        if isinstance(fn_copy.get("arguments"), str):
                            fn_copy["arguments"] = await _anonymize_json_arguments(
                                guard,
                                fn_copy["arguments"],
                                session_id=session_id,
                                entity_counts=entity_counts,
                            )
                        tc_copy["function"] = fn_copy
                    new_tool_calls.append(tc_copy)
                else:
                    new_tool_calls.append(tc)
            msg_copy["tool_calls"] = new_tool_calls

        function_call = msg_copy.get("function_call")
        if isinstance(function_call, dict):
            fc_copy = dict(function_call)
            if isinstance(fc_copy.get("arguments"), str):
                fc_copy["arguments"] = await _anonymize_json_arguments(
                    guard,
                    fc_copy["arguments"],
                    session_id=session_id,
                    entity_counts=entity_counts,
                )
            msg_copy["function_call"] = fc_copy

        sanitized_messages.append(msg_copy)

    return sanitized_messages, entity_counts, masked_user_snippets


async def _deanonymize_chat_response(
    guard: ManeeGuard,
    payload: dict[str, Any],
    *,
    session_id: str,
) -> dict[str, Any]:
    """Restore placeholder tokens across choices (content and JSON-escaped tool_calls) in non-streaming responses."""
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return payload

    for choice in choices:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if isinstance(content, str):
            message["content"] = await guard.arestore(content, session_id=session_id)
        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if isinstance(tc, dict):
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        fn["arguments"] = await _deanonymize_json_arguments(
                            guard, fn["arguments"], session_id=session_id
                        )
        function_call = message.get("function_call")
        if isinstance(function_call, dict) and isinstance(function_call.get("arguments"), str):
            function_call["arguments"] = await _deanonymize_json_arguments(
                guard, function_call["arguments"], session_id=session_id
            )
    return payload


def _invalid_request_response(
    message: str,
    *,
    param: str | None = None,
    code: str = "invalid_payload",
) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "param": param,
                "code": code,
            }
        },
    )


def _validate_chat_payload(payload: Any) -> JSONResponse | None:
    """Validate OpenAI chat completions payload structure before guardrail processing."""
    if not isinstance(payload, dict):
        return _invalid_request_response("Request body must be a JSON object.", code="invalid_body")

    messages = payload.get("messages")
    if not isinstance(messages, list) or len(messages) == 0:
        return _invalid_request_response(
            "Request must include a non-empty 'messages' array.",
            param="messages",
            code="invalid_messages",
        )

    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            return _invalid_request_response(
                f"messages[{idx}] must be an object.",
                param=f"messages[{idx}]",
                code="invalid_message_item",
            )
        role = msg.get("role")
        if not isinstance(role, str) or not role.strip():
            return _invalid_request_response(
                f"messages[{idx}].role must be a non-empty string.",
                param=f"messages[{idx}].role",
                code="invalid_message_role",
            )
        if "content" in msg and msg["content"] is not None and not isinstance(msg["content"], (str, list)):
            return _invalid_request_response(
                f"messages[{idx}].content must be a string, array, or null.",
                param=f"messages[{idx}].content",
                code="invalid_message_content",
            )
        if "name" in msg and msg["name"] is not None and not isinstance(msg["name"], str):
            return _invalid_request_response(
                f"messages[{idx}].name must be a string.",
                param=f"messages[{idx}].name",
                code="invalid_message_name",
            )
        if "tool_calls" in msg and msg["tool_calls"] is not None:
            tcs = msg["tool_calls"]
            if not isinstance(tcs, list) or any(not isinstance(tc, dict) for tc in tcs):
                return _invalid_request_response(
                    f"messages[{idx}].tool_calls must be an array of objects.",
                    param=f"messages[{idx}].tool_calls",
                    code="invalid_tool_calls",
                )
        if (
            "function_call" in msg
            and msg["function_call"] is not None
            and not isinstance(msg["function_call"], dict)
        ):
            return _invalid_request_response(
                f"messages[{idx}].function_call must be an object.",
                param=f"messages[{idx}].function_call",
                code="invalid_function_call",
            )

    if "user" in payload and payload["user"] is not None and not isinstance(payload["user"], str):
        return _invalid_request_response(
            "'user' must be a string.",
            param="user",
            code="invalid_user",
        )

    return None


def _observability_headers(
    *,
    action: AuditAction,
    pii_count: int,
    risk_score: float,
    overhead_ms: float,
    session_id: str,
) -> dict[str, str]:
    return {
        "X-Manee-Action": action,
        "X-Manee-PII-Count": str(pii_count),
        "X-Manee-Risk-Score": f"{risk_score:.4f}",
        "X-Manee-Overhead-Ms": f"{overhead_ms:.3f}",
        "X-Manee-Session-Id": session_id,
    }


def _to_audit_action(verdict: GuardrailVerdict, pii_count: int) -> AuditAction:
    if not verdict.allowed or verdict.action == GuardrailAction.BLOCK:
        return "BLOCK"
    if pii_count > 0 or verdict.action == GuardrailAction.REDACT:
        return "REDACTED"
    return "ALLOW"


def create_app(
    *,
    settings: ProxySettings | None = None,
    guard: ManeeGuard | None = None,
    vault_store: BaseVaultStore | None = None,
    audit_store: BaseAuditStore | None = None,
    metrics: ManeeMetrics | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create a configured Manee OpenAI-compatible Guardrails Proxy FastAPI instance."""
    cfg = settings or ProxySettings()
    resolved_guard = guard or ManeeGuard(
        store=vault_store,
        redis_url=None if vault_store is not None else cfg.redis_url,
        default_ttl_seconds=cfg.vault_ttl_seconds,
        block_threshold=cfg.block_threshold,
    )
    resolved_audit: BaseAuditStore
    if audit_store is not None:
        resolved_audit = audit_store
    elif cfg.audit_db_path:
        resolved_audit = SQLiteAuditStore(cfg.audit_db_path)
    else:
        resolved_audit = InMemoryAuditStore()

    resolved_metrics = metrics or ManeeMetrics()
    owns_client = http_client is None

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if http_client is not None:
            application.state.http_client = http_client
        else:
            application.state.http_client = httpx.AsyncClient(
                timeout=httpx.Timeout(cfg.upstream_timeout_seconds)
            )
        try:
            yield
        finally:
            if owns_client:
                await application.state.http_client.aclose()
            if isinstance(resolved_audit, SQLiteAuditStore):
                resolved_audit.close()

    app = FastAPI(
        title="Manee (مَنيع) — Arabic AI Guardrails & MENA PII Proxy",
        description="Low-latency Arabic Prompt Injection Defense & Reversible MENA PII Vault Proxy.",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Manee-Action",
            "X-Manee-PII-Count",
            "X-Manee-Risk-Score",
            "X-Manee-Overhead-Ms",
            "X-Manee-Session-Id",
        ],
    )

    app.state.settings = cfg
    app.state.guard = resolved_guard
    app.state.audit_store = resolved_audit
    app.state.metrics = resolved_metrics

    async def require_client_id(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> str:
        """Fail-closed constant-time API key authentication returning a tenant client_id."""
        configured_keys = [k for k in cfg.api_keys if k]
        if not configured_keys:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": {
                        "message": "Manee API authentication is not configured (MANEE_API_KEYS is empty).",
                        "type": "configuration_error",
                        "code": "auth_not_configured",
                    }
                },
            )

        candidate = (x_api_key.strip() if x_api_key else None) or _extract_bearer_token(authorization)
        if not candidate:
            raise HTTPException(
                status_code=401,
                detail={
                    "error": {
                        "message": "Missing Manee API key. Provide X-API-Key or Authorization: Bearer <key>.",
                        "type": "authentication_error",
                        "code": "missing_api_key",
                    }
                },
            )

        matched_key: str | None = None
        for valid_key in configured_keys:
            if hmac.compare_digest(candidate, valid_key):
                matched_key = valid_key

        if matched_key is None:
            raise HTTPException(
                status_code=401,
                detail={
                    "error": {
                        "message": "Invalid Manee API key.",
                        "type": "authentication_error",
                        "code": "invalid_api_key",
                    }
                },
            )

        return _derive_client_id(matched_key)

    def _record_audit(
        *,
        client_id: str,
        session_id: str,
        endpoint: str,
        action: AuditAction,
        verdict: GuardrailVerdict,
        pii_entity_counts: dict[str, int],
        masked_text: str,
        latency_ms: float,
    ) -> None:
        pii_total = sum(pii_entity_counts.values())
        event = AuditEvent(
            client_id=client_id,
            session_id=redact_session_id(client_id, session_id),
            endpoint=endpoint,
            action=action,
            risk_score=verdict.risk_score,
            matched_categories=list(verdict.matched_categories),
            dialect_hint=verdict.dialect_hint,
            pii_count=pii_total,
            pii_entity_counts=dict(pii_entity_counts),
            masked_preview=build_masked_preview(masked_text),
            latency_ms=round(latency_ms, 3),
        )
        resolved_audit.record(event)
        resolved_metrics.observe_request(
            endpoint=endpoint,
            action=action,
            overhead_ms=latency_ms,
            dialect_hint=verdict.dialect_hint,
            matched_categories=verdict.matched_categories,
            pii_entity_counts=pii_entity_counts,
        )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "manee",
            "version": __version__,
            "vault_store": type(resolved_guard.vault.store).__name__,
            "audit_store": type(resolved_audit).__name__,
            "upstream_configured": bool(cfg.upstream_base_url),
            "upstream_ready": bool(cfg.upstream_base_url and cfg.upstream_api_key),
            "upstream_default_model": cfg.upstream_default_model or None,
            "auth_configured": bool(cfg.api_keys),
        }

    @app.get("/metrics")
    async def prometheus_metrics(
        _client_id: str = Depends(require_client_id),
    ) -> Response:
        payload, content_type = resolved_metrics.render()
        return Response(content=payload, media_type=content_type)

    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        return HTMLResponse(content=load_dashboard_html(), status_code=200)

    @app.get("/v1/audit/events")
    async def list_audit_events(
        action: str | None = Query(default=None, description="Filter by BLOCK, REDACTED, or ALLOW."),
        limit: int = Query(default=50, ge=1, le=500),
        client_id: str = Depends(require_client_id),
    ) -> dict[str, Any]:
        events = resolved_audit.list_events(client_id=client_id, action=action, limit=limit)
        return {
            "count": len(events),
            "events": [ev.model_dump() for ev in events],
        }

    @app.get("/v1/audit/summary", response_model=AuditSummary)
    async def audit_summary(
        client_id: str = Depends(require_client_id),
    ) -> AuditSummary:
        return resolved_audit.summary(client_id=client_id)

    @app.post("/v1/guard/scan", response_model=GuardScanResponse)
    async def guard_scan(
        body: GuardScanRequest,
        response: Response,
        client_id: str = Depends(require_client_id),
    ) -> GuardScanResponse:
        session_id = body.session_id or f"scan-{uuid.uuid4().hex[:10]}"
        scoped_session_id = _vault_session_key(client_id, session_id)
        eval_result = await resolved_guard.aevaluate(body.text, session_id=scoped_session_id)
        verdict = eval_result.verdict
        anon = eval_result.anonymization

        entity_counts: Counter[str] = Counter(r.entity_type.value for r in anon.redactions)
        action = _to_audit_action(verdict, anon.entity_count)

        _record_audit(
            client_id=client_id,
            session_id=session_id,
            endpoint="/v1/guard/scan",
            action=action,
            verdict=verdict,
            pii_entity_counts=dict(entity_counts),
            masked_text=anon.anonymized_text,
            latency_ms=eval_result.total_latency_ms,
        )

        headers = _observability_headers(
            action=action,
            pii_count=anon.entity_count,
            risk_score=verdict.risk_score,
            overhead_ms=eval_result.total_latency_ms,
            session_id=session_id,
        )
        for key, val in headers.items():
            response.headers[key] = val

        simulated_llm_masked_reply: str | None = None
        rehydrated_preview: str | None = None
        if body.include_rehydration_preview and verdict.allowed:
            unique_tokens = list(dict.fromkeys(r.token for r in anon.redactions))
            if unique_tokens:
                joined_tokens = " ، ".join(unique_tokens)
                simulated_llm_masked_reply = (
                    f"تم التحقق من الطلب بنجاح باستخدام الرموز المشفّرة: {joined_tokens}. "
                    "لم يتم إرسال أي بيانات شخصية أصلية إلى مزود النموذج السحابي."
                )

                async def _tiny_chunks(payload: str) -> AsyncIterator[str]:
                    for idx in range(0, len(payload), 4):
                        yield payload[idx : idx + 4]

                restored_parts = [
                    piece
                    async for piece in resolved_guard.astream_restore(
                        _tiny_chunks(simulated_llm_masked_reply),
                        session_id=scoped_session_id,
                    )
                ]
                rehydrated_preview = "".join(restored_parts)
            else:
                simulated_llm_masked_reply = (
                    "النص آمن ولا يحتوي على بيانات شخصية حساسة. تم تمرير الطلب مباشرة."
                )
                rehydrated_preview = simulated_llm_masked_reply

        return GuardScanResponse(
            session_id=session_id,
            allowed=verdict.allowed,
            action=action,
            risk_score=verdict.risk_score,
            matched_categories=list(verdict.matched_categories),
            dialect_hint=verdict.dialect_hint,
            masked_text=anon.anonymized_text,
            pii_count=anon.entity_count,
            entities=[
                GuardScanEntity(
                    token=r.token,
                    entity_type=r.entity_type.value,
                    start=r.start,
                    end=r.end,
                    confidence=r.confidence,
                    detector=r.detector,
                    metadata=dict(r.metadata),
                )
                for r in anon.redactions
            ],
            latency_ms=round(eval_result.total_latency_ms, 3),
            simulated_llm_masked_reply=simulated_llm_masked_reply,
            rehydrated_preview=rehydrated_preview,
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        x_manee_session_id: str | None = Header(default=None, alias="X-Manee-Session-Id"),
        client_id: str = Depends(require_client_id),
    ) -> Response:
        t0 = time.perf_counter()
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": "Invalid JSON request body.",
                        "type": "invalid_request_error",
                        "param": None,
                        "code": "invalid_json",
                    }
                },
            )

        if (validation_err := _validate_chat_payload(payload)) is not None:
            return validation_err

        session_id = x_manee_session_id or f"chat-{uuid.uuid4().hex[:12]}"
        scoped_session_id = _vault_session_key(client_id, session_id)
        messages: list[dict[str, Any]] = payload["messages"]

        # 1. Scan untrusted messages (user, tool, function) while trusting system prompts
        untrusted_texts = _extract_untrusted_texts(messages)
        combined_untrusted_text = "\n".join(untrusted_texts)
        verdict = _scan_untrusted_messages(resolved_guard, untrusted_texts)

        if not verdict.allowed:
            # Always mask PII before persisting masked_preview in audit log (zero plaintext PII)
            scrubbed = await resolved_guard.aprotect(
                combined_untrusted_text, session_id=scoped_session_id
            )
            entity_counts = Counter(r.entity_type.value for r in scrubbed.redactions)
            overhead_ms = (time.perf_counter() - t0) * 1000.0

            _record_audit(
                client_id=client_id,
                session_id=session_id,
                endpoint="/v1/chat/completions",
                action="BLOCK",
                verdict=verdict,
                pii_entity_counts=dict(entity_counts),
                masked_text=scrubbed.anonymized_text,
                latency_ms=overhead_ms,
            )
            headers = _observability_headers(
                action="BLOCK",
                pii_count=scrubbed.entity_count,
                risk_score=verdict.risk_score,
                overhead_ms=overhead_ms,
                session_id=session_id,
            )
            return JSONResponse(
                status_code=400,
                headers=headers,
                content={
                    "error": {
                        "message": (
                            "تم حظر الطلب بواسطة مَنيع لاشتباهه في محاولة حقن أوامر (Prompt Injection). | "
                            "Request blocked by Manee due to suspected prompt injection."
                        ),
                        "type": "guardrail_violation",
                        "param": "messages",
                        "code": "prompt_injection_detected",
                        "manee": {
                            "action": "BLOCK",
                            "risk_score": verdict.risk_score,
                            "matched_categories": verdict.matched_categories,
                            "dialect_hint": verdict.dialect_hint,
                        },
                    }
                },
            )

        # 2. Anonymize MENA PII into encrypted PIIVault before forwarding upstream
        sanitized_messages, entity_counts, masked_user_snippets = await _anonymize_messages(
            resolved_guard,
            messages,
            session_id=scoped_session_id,
        )
        outbound_payload = dict(payload)
        outbound_payload["messages"] = sanitized_messages
        if (
            not isinstance(outbound_payload.get("model"), str)
            or not outbound_payload["model"].strip()
        ) and cfg.upstream_default_model:
            outbound_payload["model"] = cfg.upstream_default_model
        if isinstance(outbound_payload.get("user"), str):
            res_user = await resolved_guard.aprotect(
                outbound_payload["user"], session_id=scoped_session_id
            )
            outbound_payload["user"] = res_user.anonymized_text
            for red in res_user.redactions:
                entity_counts[red.entity_type.value] += 1

        pii_total = sum(entity_counts.values())
        action: AuditAction = "REDACTED" if pii_total > 0 else "ALLOW"
        is_stream = bool(outbound_payload.get("stream", False))

        # Never forward client's Manee API key upstream; strictly use UPSTREAM_API_KEY
        upstream_headers: dict[str, str] = {"Content-Type": "application/json"}
        if cfg.upstream_api_key:
            upstream_headers["Authorization"] = f"Bearer {cfg.upstream_api_key}"

        upstream_url = _upstream_completions_url(cfg.upstream_base_url)
        client: httpx.AsyncClient = request.app.state.http_client

        # Measure pre-upstream guardrail overhead
        pre_overhead_ms = (time.perf_counter() - t0) * 1000.0
        masked_preview_src = " ".join(masked_user_snippets)

        if is_stream:
            upstream_req = client.build_request(
                "POST",
                upstream_url,
                json=outbound_payload,
                headers=upstream_headers,
            )
            try:
                upstream_resp = await client.send(upstream_req, stream=True)
            except httpx.HTTPError as exc:
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": {
                            "message": f"Upstream LLM gateway unreachable: {exc}",
                            "type": "upstream_error",
                            "code": "upstream_connection_error",
                        }
                    },
                )

            if upstream_resp.status_code >= 400:
                raw_err = await upstream_resp.aread()
                await upstream_resp.aclose()
                return Response(
                    content=raw_err,
                    status_code=upstream_resp.status_code,
                    media_type=upstream_resp.headers.get("content-type", "application/json"),
                )

            _record_audit(
                client_id=client_id,
                session_id=session_id,
                endpoint="/v1/chat/completions",
                action=action,
                verdict=verdict,
                pii_entity_counts=dict(entity_counts),
                masked_text=masked_preview_src,
                latency_ms=pre_overhead_ms,
            )
            obs_headers = _observability_headers(
                action=action,
                pii_count=pii_total,
                risk_score=verdict.risk_score,
                overhead_ms=pre_overhead_ms,
                session_id=session_id,
            )

            async def _sse_stream() -> AsyncIterator[bytes]:
                streamers: dict[int, StreamDeanonymizer] = {}
                tool_streamers: dict[tuple[int, int], StreamDeanonymizer] = {}
                last_template: dict[str, Any] = {
                    "id": f"chatcmpl-{uuid.uuid4().hex[:8]}",
                    "object": "chat.completion.chunk",
                }
                try:
                    async for raw_line in upstream_resp.aiter_lines():
                        if not raw_line:
                            continue
                        if not raw_line.startswith("data:"):
                            yield (raw_line + "\n").encode("utf-8")
                            continue

                        data_str = raw_line[5:].strip()
                        if data_str == "[DONE]":
                            # Flush any trailing buffered content and tool_call arguments before [DONE]
                            for idx, streamer in streamers.items():
                                tail = await streamer.aflush()
                                if tail:
                                    flush_chunk = {
                                        **last_template,
                                        "choices": [
                                            {
                                                "index": idx,
                                                "delta": {"content": tail},
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                    yield (
                                        f"data: {json.dumps(flush_chunk, ensure_ascii=False)}\n\n"
                                    ).encode()
                            for (c_idx, tc_idx), tc_streamer in tool_streamers.items():
                                tc_tail = await tc_streamer.aflush()
                                if tc_tail:
                                    flush_tc_chunk = {
                                        **last_template,
                                        "choices": [
                                            {
                                                "index": c_idx,
                                                "delta": {
                                                    "tool_calls": [
                                                        {
                                                            "index": tc_idx,
                                                            "function": {"arguments": tc_tail},
                                                        }
                                                    ]
                                                },
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                    yield (
                                        f"data: {json.dumps(flush_tc_chunk, ensure_ascii=False)}\n\n"
                                    ).encode()
                            yield b"data: [DONE]\n\n"
                            continue

                        try:
                            chunk_obj = json.loads(data_str)
                        except json.JSONDecodeError:
                            yield (raw_line + "\n\n").encode("utf-8")
                            continue

                        if isinstance(chunk_obj, dict):
                            for key in ("id", "object", "created", "model"):
                                if key in chunk_obj:
                                    last_template[key] = chunk_obj[key]

                        choices = chunk_obj.get("choices") if isinstance(chunk_obj, dict) else None
                        if not isinstance(choices, list):
                            yield (
                                f"data: {json.dumps(chunk_obj, ensure_ascii=False)}\n\n"
                            ).encode()
                            continue

                        should_emit_chunk = False
                        for choice in choices:
                            if not isinstance(choice, dict):
                                continue
                            idx = int(choice.get("index", 0))
                            delta = choice.get("delta")
                            finish_reason = choice.get("finish_reason")
                            streamer = streamers.setdefault(
                                idx,
                                resolved_guard.vault.create_stream_deanonymizer(
                                    session_id=scoped_session_id
                                ),
                            )

                            choice_has_output = False
                            if isinstance(delta, dict):
                                if isinstance(delta.get("content"), str):
                                    emitted = await streamer.aprocess_chunk(delta["content"])
                                    if finish_reason is not None:
                                        emitted += await streamer.aflush()
                                    delta["content"] = emitted
                                    if emitted or len(delta) > 1:
                                        choice_has_output = True
                                elif finish_reason is not None:
                                    tail = await streamer.aflush()
                                    if tail:
                                        delta["content"] = tail
                                        choice_has_output = True

                                delta_tcs = delta.get("tool_calls")
                                if isinstance(delta_tcs, list):
                                    for pos, tc in enumerate(delta_tcs):
                                        if not isinstance(tc, dict):
                                            continue
                                        tc_idx = int(tc.get("index", pos))
                                        fn = tc.get("function")
                                        if isinstance(fn, dict) and isinstance(
                                            fn.get("arguments"), str
                                        ):
                                            tc_streamer = tool_streamers.setdefault(
                                                (idx, tc_idx),
                                                resolved_guard.vault.create_stream_deanonymizer(
                                                    session_id=scoped_session_id,
                                                    json_escape_values=True,
                                                ),
                                            )
                                            emitted_args = await tc_streamer.aprocess_chunk(
                                                fn["arguments"]
                                            )
                                            if finish_reason is not None:
                                                emitted_args += await tc_streamer.aflush()
                                            fn["arguments"] = emitted_args
                                            if emitted_args or tc.get("id") or fn.get("name"):
                                                choice_has_output = True
                                        else:
                                            choice_has_output = True

                                if finish_reason is not None:
                                    flushed_tcs: list[dict[str, Any]] = []
                                    for (c_i, tc_i), tc_s in list(tool_streamers.items()):
                                        if c_i != idx:
                                            continue
                                        tc_tail = await tc_s.aflush()
                                        if tc_tail:
                                            flushed_tcs.append(
                                                {
                                                    "index": tc_i,
                                                    "function": {"arguments": tc_tail},
                                                }
                                            )
                                    if flushed_tcs:
                                        existing_tcs = delta.get("tool_calls")
                                        if isinstance(existing_tcs, list):
                                            existing_tcs.extend(flushed_tcs)
                                        else:
                                            delta["tool_calls"] = flushed_tcs
                                        choice_has_output = True

                                if finish_reason is not None or not (
                                    "content" in delta or "tool_calls" in delta
                                ):
                                    choice_has_output = True
                            else:
                                if finish_reason is not None:
                                    tail = await streamer.aflush()
                                    if tail:
                                        choice["delta"] = {"content": tail}
                                choice_has_output = True

                            if choice_has_output:
                                should_emit_chunk = True

                        if should_emit_chunk:
                            yield (
                                f"data: {json.dumps(chunk_obj, ensure_ascii=False)}\n\n"
                            ).encode()
                finally:
                    await upstream_resp.aclose()

            return StreamingResponse(
                _sse_stream(),
                status_code=200,
                media_type="text/event-stream",
                headers=obs_headers,
            )

        # Non-streaming JSON upstream forward + response deanonymization
        try:
            upstream_resp = await client.post(
                upstream_url,
                json=outbound_payload,
                headers=upstream_headers,
            )
        except httpx.HTTPError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error": {
                        "message": f"Upstream LLM gateway unreachable: {exc}",
                        "type": "upstream_error",
                        "code": "upstream_connection_error",
                    }
                },
            )

        if upstream_resp.status_code >= 400:
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                media_type=upstream_resp.headers.get("content-type", "application/json"),
            )

        t_post = time.perf_counter()
        resp_json = upstream_resp.json()
        if isinstance(resp_json, dict):
            resp_json = await _deanonymize_chat_response(
                resolved_guard,
                resp_json,
                session_id=scoped_session_id,
            )
        post_overhead_ms = (time.perf_counter() - t_post) * 1000.0
        total_overhead_ms = pre_overhead_ms + post_overhead_ms

        _record_audit(
            client_id=client_id,
            session_id=session_id,
            endpoint="/v1/chat/completions",
            action=action,
            verdict=verdict,
            pii_entity_counts=dict(entity_counts),
            masked_text=masked_preview_src,
            latency_ms=total_overhead_ms,
        )
        obs_headers = _observability_headers(
            action=action,
            pii_count=pii_total,
            risk_score=verdict.risk_score,
            overhead_ms=total_overhead_ms,
            session_id=session_id,
        )
        return JSONResponse(content=resp_json, status_code=200, headers=obs_headers)

    return app


load_dotenv(override=False)

app = create_app()
