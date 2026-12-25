"""TDD tests for Commit 2: upstream tool_calls/user/name masking, SSE tool_calls restore, and detector gaps."""

from __future__ import annotations

import json

import httpx
import respx

from manee import EntityType, MENAPIIDetector
from manee.proxy.app import ProxySettings, create_app
from manee.proxy.audit import InMemoryAuditStore
from manee.proxy.metrics import ManeeMetrics

TEST_KEY = "commit2-test-key"
AUTH = {"X-API-Key": TEST_KEY}


def _make_app() -> object:
    settings = ProxySettings(
        upstream_base_url="http://mock-llm-gateway.local",
        upstream_api_key="upstream-secret",
        api_keys=[TEST_KEY],
        redis_url=None,
        audit_db_path=None,
    )
    return create_app(
        settings=settings,
        audit_store=InMemoryAuditStore(),
        metrics=ManeeMetrics(),
    )


# --- Detector Gap Tests ---


def test_phone_formats_dotted_and_parenthesized_country_codes() -> None:
    detector = MENAPIIDetector()
    text = "اتصل بي على 0100.123.4567 أو (+20) 1001234567 أو (+966) 55 123 4567 أو (+971) 50.123.4567"
    matches = [m for m in detector.detect(text) if m.entity_type == EntityType.AR_PHONE]

    assert [m.text for m in matches] == [
        "0100.123.4567",
        "(+20) 1001234567",
        "(+966) 55 123 4567",
        "(+971) 50.123.4567",
    ]
    for m in matches:
        assert text[m.start : m.end] == m.text


def test_arabic_and_bilingual_name_detection_and_negation_guards() -> None:
    detector = MENAPIIDetector()

    # 1. "أنا محمد علي" -> should catch "محمد علي"
    m1 = [m for m in detector.detect("مرحباً، أنا محمد علي أريد فتح حساب") if m.entity_type == EntityType.AR_NAME]
    assert [m.text for m in m1] == ["محمد علي"]

    # 2. "اسمي Ahmed Hassan" -> Arabic cue + Latin capitalized name
    m2 = [m for m in detector.detect("اسمي Ahmed Hassan ورقم هاتفي 0100.123.4567") if m.entity_type == EntityType.AR_NAME]
    assert [m.text for m in m2] == ["Ahmed Hassan"]

    # 3. Negation / filler phrases MUST NOT be treated as person names
    negation_cases = [
        "اسمي مش مهم دلوقتي، عايز أستفسر عن الرصيد",
        "اسمي غير معروف حالياً",
        "اسمي مو مهم، المهم تحل المشكلة",
        "الاسم ليس مهماً الآن",
        "أنا مش فاهم خطوات التفعيل",
        "أنا عايز أفتح حساب توفير جديد",
        "أنا عميل قديم في البنك",
    ]
    for sentence in negation_cases:
        found = [m for m in detector.detect(sentence) if m.entity_type == EntityType.AR_NAME]
        assert found == [], f"Unexpected AR_NAME false positive in {sentence!r}: {found}"


# --- Proxy Upstream PII Masking & Streamed Tool-Call Restoration ---


async def test_proxy_masks_tool_calls_user_name_and_preserves_valid_json() -> None:
    app = _make_app()
    captured_payload: dict[str, object] = {}

    def _mock_upstream(request: httpx.Request) -> httpx.Response:
        nonlocal captured_payload
        captured_payload = json.loads(request.content.decode("utf-8"))
        # Upstream returns non-streaming tool_calls referencing the placeholders
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-tool-1",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "lookup_customer",
                                        "arguments": json.dumps(
                                            {
                                                "phone": "<AR_PHONE_2>",
                                                "email": "<EMAIL_1>",
                                                "note": "Client <AR_NAME_1>",
                                            },
                                            ensure_ascii=False,
                                        ),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
            },
        )

    with respx.mock:
        respx.post("http://mock-llm-gateway.local/v1/chat/completions").mock(
            side_effect=_mock_upstream
        )
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    headers={**AUTH, "X-Manee-Session-Id": "tool-sess-1"},
                    json={
                        "model": "gpt-4o-mini",
                        "user": "customer.user@example.eg",
                        "messages": [
                            {
                                "role": "user",
                                "name": "user_01009998887",
                                "content": [
                                    {"type": "text", "text": "اسمي Ahmed Hassan وهاتفي 0100.123.4567"}
                                ],
                            },
                            {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_hist_1",
                                        "type": "function",
                                        "function": {
                                            "name": "verify_id",
                                            "arguments": json.dumps(
                                                {
                                                    "phone": "0100.123.4567",
                                                    "email": "customer.user@example.eg",
                                                    "nested": ["(+20) 1001234567"],
                                                }
                                            ),
                                        },
                                    }
                                ],
                            },
                            {
                                "role": "tool",
                                "tool_call_id": "call_hist_1",
                                "name": "verify_id",
                                "content": "Verified phone (+20) 1001234567 for customer.user@example.eg",
                            },
                        ],
                    },
                )

    assert resp.status_code == 200

    # 1. Verify ZERO plaintext PII reached upstream in ANY field
    upstream_raw = json.dumps(captured_payload, ensure_ascii=False)
    for secret in (
        "01009998887",
        "0100.123.4567",
        "(+20) 1001234567",
        "customer.user@example.eg",
        "Ahmed Hassan",
    ):
        assert secret not in upstream_raw, f"Secret {secret!r} leaked to upstream!"

    # 2. Verify history tool_calls.function.arguments remained valid JSON
    hist_args_str = captured_payload["messages"][1]["tool_calls"][0]["function"]["arguments"]  # type: ignore[index]
    hist_args = json.loads(hist_args_str)
    assert hist_args["phone"].startswith("<AR_PHONE_")
    assert hist_args["email"].startswith("<EMAIL_")
    assert hist_args["nested"][0].startswith("<AR_PHONE_")

    # 3. Verify response tool_calls.function.arguments is valid JSON with restored values
    resp_args_str = resp.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    resp_args = json.loads(resp_args_str)
    assert resp_args["phone"] == "0100.123.4567"
    assert resp_args["email"] == "customer.user@example.eg"
    assert "Ahmed Hassan" in resp_args["note"]


async def test_non_streaming_tool_call_restoration_json_escapes_special_chars() -> None:
    app = _make_app()
    from manee.proxy.app import _derive_client_id, _vault_session_key

    with respx.mock:
        respx.post("http://mock-llm-gateway.local/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "chatcmpl-tool-esc",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_esc",
                                        "type": "function",
                                        "function": {
                                            "name": "save_note",
                                            "arguments": '{"note":"<AR_NAME_77>"}',
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                },
            )
        )
        async with app.router.lifespan_context(app):
            scoped_sid = _vault_session_key(_derive_client_id(TEST_KEY), "esc-sess")
            vault_impl = app.state.guard.vault._vault
            await vault_impl.store.put(
                scoped_sid,
                "<AR_NAME_77>",
                vault_impl._encrypt('Quoted "Name"\\path\nline2'),
                3600.0,
            )
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    headers={**AUTH, "X-Manee-Session-Id": "esc-sess"},
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "مرحبا"}]},
                )

    assert resp.status_code == 200
    args_str = resp.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(args_str) == {"note": 'Quoted "Name"\\path\nline2'}


async def test_proxy_sse_streaming_restores_split_tool_call_arguments_and_json_escapes() -> None:
    app = _make_app()
    # Pre-seed a vaulted value containing quotes, backslash, and newline to prove JSON escaping!
    scoped_sid = None

    sse_chunks = [
        {
            "id": "c-tool-sse",
            "object": "chat.completion.chunk",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_stream_1",
                                "type": "function",
                                "function": {"name": "send_sms", "arguments": '{"phone":"<AR_PH'},
                            }
                        ],
                    },
                    "finish_reason": None,
                }
            ],
        },
        {
            "id": "c-tool-sse",
            "object": "chat.completion.chunk",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": 'ONE_1>","special":"<AR_NA'}}
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        },
        {
            "id": "c-tool-sse",
            "object": "chat.completion.chunk",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": 'ME_99>"}'}}
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        },
        {
            "id": "c-tool-sse",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
        },
    ]
    raw_sse = "".join(f"data: {json.dumps(c)}\n\n" for c in sse_chunks) + "data: [DONE]\n\n"

    with respx.mock:
        respx.post("http://mock-llm-gateway.local/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=raw_sse.encode("utf-8"),
            )
        )
        async with app.router.lifespan_context(app):
            # Seed a special token with quotes, backslash, and newline under this client's session
            from manee.proxy.app import _derive_client_id, _vault_session_key

            client_id = _derive_client_id(TEST_KEY)
            scoped_sid = _vault_session_key(client_id, "sse-tool-sess")
            vault_impl = app.state.guard.vault._vault
            await vault_impl.store.put(
                scoped_sid,
                "<AR_NAME_99>",
                vault_impl._encrypt('Ahmed "Al-Masri"\\line1\nline2'),
                3600.0,
            )

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    headers={**AUTH, "X-Manee-Session-Id": "sse-tool-sess"},
                    json={
                        "model": "gpt-4o-mini",
                        "stream": True,
                        "messages": [{"role": "user", "content": "هاتفي 0100.123.4567"}],
                    },
                )

    assert resp.status_code == 200
    arg_fragments: list[str] = []
    for line in resp.text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            continue
        obj = json.loads(data)
        delta = obj["choices"][0]["delta"]
        for tc in delta.get("tool_calls") or []:
            fn = tc.get("function") or {}
            if fn.get("arguments"):
                arg_fragments.append(fn["arguments"])

    full_args_str = "".join(arg_fragments)
    parsed_args = json.loads(full_args_str)  # MUST remain strictly valid JSON!
    assert parsed_args["phone"] == "0100.123.4567"
    assert parsed_args["special"] == 'Ahmed "Al-Masri"\\line1\nline2'
