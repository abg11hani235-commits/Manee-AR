"""TDD tests for Commit 4: malformed chat/completions payloads return clean OpenAI 400 errors."""

from __future__ import annotations

import httpx
import pytest

from manee.proxy.app import ProxySettings, create_app
from manee.proxy.audit import InMemoryAuditStore
from manee.proxy.metrics import ManeeMetrics

TEST_KEY = "commit4-test-key"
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


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"messages": ["hello"]},
        {"messages": [123, None]},
        {"messages": [{"content": "missing role"}]},
        {"messages": [{"role": 123, "content": "hi"}]},
        {"messages": [{"role": "user", "content": 999}]},
        {"messages": [{"role": "assistant", "content": None, "tool_calls": "not-a-list"}]},
        {"messages": [{"role": "assistant", "content": None, "tool_calls": ["not-a-dict"]}]},
        {"messages": [{"role": "user", "content": [{"type": "text", "text": "ok"}], "name": 42}]},
        {"messages": []},
    ],
)
async def test_malformed_messages_return_openai_400_never_500(bad_payload: dict[str, object]) -> None:
    app = _make_app()

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/v1/chat/completions",
                headers=AUTH,
                json=bad_payload,
            )

    assert resp.status_code == 400, f"Expected 400 for {bad_payload!r}, got {resp.status_code}: {resp.text}"
    body = resp.json()
    assert "error" in body
    assert body["error"]["type"] == "invalid_request_error"
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
