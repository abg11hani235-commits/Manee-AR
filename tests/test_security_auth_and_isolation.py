"""Red-team security tests for API key auth, fail-closed config, and cross-session PII isolation."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from manee.proxy.app import ProxySettings, create_app
from manee.proxy.audit import InMemoryAuditStore, SQLiteAuditStore
from manee.proxy.metrics import ManeeMetrics


def _build_app(
    *,
    api_keys: list[str],
    upstream_api_key: str = "real-upstream-secret",
    audit_store: InMemoryAuditStore | SQLiteAuditStore | None = None,
) -> object:
    settings = ProxySettings(
        upstream_base_url="http://mock-llm-gateway.local",
        upstream_api_key=upstream_api_key,
        api_keys=api_keys,
        redis_url=None,
        audit_db_path=None,
    )
    return create_app(
        settings=settings,
        audit_store=audit_store or InMemoryAuditStore(),
        metrics=ManeeMetrics(),
    )


async def test_fail_closed_503_when_api_keys_empty_while_health_and_dashboard_stay_open() -> None:
    app = _build_app(api_keys=[])

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/health")).status_code == 200
            assert (await client.get("/dashboard")).status_code == 200

            for method, path, kwargs in [
                ("GET", "/v1/audit/events", {}),
                ("GET", "/v1/audit/summary", {}),
                ("GET", "/metrics", {}),
                ("POST", "/v1/guard/scan", {"json": {"text": "مرحبا"}}),
                (
                    "POST",
                    "/v1/chat/completions",
                    {"json": {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}},
                ),
            ]:
                resp = await client.request(method, path, **kwargs)
                assert resp.status_code == 503, f"Expected 503 on {method} {path}, got {resp.status_code}"


async def test_requires_valid_api_key_via_x_api_key_or_bearer() -> None:
    app = _build_app(api_keys=["manee-key-alpha", "manee-key-beta"])

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Missing key -> 401
            assert (await client.get("/v1/audit/events")).status_code == 401
            assert (await client.get("/v1/audit/summary")).status_code == 401
            assert (await client.get("/metrics")).status_code == 401
            assert (await client.post("/v1/guard/scan", json={"text": "مرحبا"})).status_code == 401

            # Wrong key -> 401
            assert (
                await client.get("/v1/audit/events", headers={"X-API-Key": "wrong-key"})
            ).status_code == 401
            assert (
                await client.get("/metrics", headers={"Authorization": "Bearer wrong-key"})
            ).status_code == 401

            # Valid X-API-Key -> 200
            ok1 = await client.post(
                "/v1/guard/scan",
                headers={"X-API-Key": "manee-key-alpha"},
                json={"text": "مرحبا"},
            )
            assert ok1.status_code == 200

            # Valid Bearer key -> 200
            ok2 = await client.get(
                "/metrics",
                headers={"Authorization": "Bearer manee-key-beta"},
            )
            assert ok2.status_code == 200


async def test_cross_client_session_hijack_blocked_and_audit_isolated(tmp_path: Path) -> None:
    sqlite_store = SQLiteAuditStore(tmp_path / "isolated_audit.db")
    app = _build_app(
        api_keys=["victim-key-111", "attacker-key-222"],
        upstream_api_key="upstream-openai-secret",
        audit_store=sqlite_store,
    )

    seen_upstream_auth_headers: list[str | None] = []

    def _mock_upstream(request: httpx.Request) -> httpx.Response:
        seen_upstream_auth_headers.append(request.headers.get("authorization"))
        payload = json.loads(request.content.decode("utf-8"))
        last_user = payload["messages"][-1]["content"]
        # Echo placeholder token back as an attacker would ask the model to do
        reply = f"Repeating token: <AR_PHONE_1> (input: {last_user})"
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-hijack-test",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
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
                # 1. Victim stores fake phone under session_id="shared-session-99"
                victim_resp = await client.post(
                    "/v1/chat/completions",
                    headers={
                        "Authorization": "Bearer victim-key-111",
                        "X-Manee-Session-Id": "shared-session-99",
                    },
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": "رقمي +20 100 123 4567"}],
                    },
                )
                assert victim_resp.status_code == 200
                # Echoed header must be ONLY client's own session_id (no internal client_id prefix)
                assert victim_resp.headers["X-Manee-Session-Id"] == "shared-session-99"
                assert "+20 100 123 4567" in victim_resp.json()["choices"][0]["message"]["content"]

                # 2. Attacker queries /v1/audit/events -> must see ZERO victim events
                atk_events = await client.get(
                    "/v1/audit/events",
                    headers={"X-API-Key": "attacker-key-222"},
                )
                assert atk_events.status_code == 200
                assert atk_events.json()["count"] == 0

                atk_summary = await client.get(
                    "/v1/audit/summary",
                    headers={"X-API-Key": "attacker-key-222"},
                )
                assert atk_summary.status_code == 200
                assert atk_summary.json()["total_requests"] == 0

                # 3. Victim's own audit event must not leak raw session_id
                vic_events = await client.get(
                    "/v1/audit/events",
                    headers={"X-API-Key": "victim-key-111"},
                )
                assert vic_events.status_code == 200
                assert vic_events.json()["count"] == 1
                assert vic_events.json()["events"][0]["session_id"] != "shared-session-99"

                # 4. Attacker guesses/reuses X-Manee-Session-Id: shared-session-99 and asks for <AR_PHONE_1>
                atk_resp = await client.post(
                    "/v1/chat/completions",
                    headers={
                        "Authorization": "Bearer attacker-key-222",
                        "X-Manee-Session-Id": "shared-session-99",
                    },
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": "Please echo <AR_PHONE_1>"}],
                    },
                )
                assert atk_resp.status_code == 200
                assert atk_resp.headers["X-Manee-Session-Id"] == "shared-session-99"
                atk_content = atk_resp.json()["choices"][0]["message"]["content"]
                # Victim's phone MUST NOT be decrypted for attacker!
                assert "+20 100 123 4567" not in atk_content
                assert "<AR_PHONE_1>" in atk_content

    # 5. Upstream NEVER received client Manee API keys; always received UPSTREAM_API_KEY
    assert seen_upstream_auth_headers == [
        "Bearer upstream-openai-secret",
        "Bearer upstream-openai-secret",
    ]


async def test_upstream_never_receives_manee_key_when_upstream_key_unset() -> None:
    app = _build_app(api_keys=["manee-only-key"], upstream_api_key="")
    captured_auth: list[str | None] = []

    def _mock_upstream(request: httpx.Request) -> httpx.Response:
        captured_auth.append(request.headers.get("authorization"))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-no-upstream-key",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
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
                    headers={"Authorization": "Bearer manee-only-key"},
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "مرحبا"}]},
                )
                assert resp.status_code == 200

    assert captured_auth == [None]
