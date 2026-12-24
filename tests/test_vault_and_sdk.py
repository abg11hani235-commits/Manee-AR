"""Tests for Fernet-encrypted PII Vault, TTL, RedisVaultStore, StreamDeanonymizer, and SDK."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from cryptography.fernet import Fernet

from manee import (
    InMemoryVaultStore,
    ManeeGuard,
    ManeeVault,
    PIIVault,
    RedisVaultStore,
    StreamDeanonymizer,
)


class FakeAsyncRedis:
    """Minimal in-memory async Redis double verifying keys, ciphertexts, and TTL calls."""

    def __init__(self) -> None:
        self.kv: dict[str, bytes] = {}
        self.sets: dict[str, set[bytes]] = {}
        self.ttls: dict[str, int] = {}

    async def set(self, key: str, value: bytes | str, *, ex: int | None = None) -> bool:
        self.kv[key] = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        if ex is not None:
            self.ttls[key] = ex
        return True

    async def get(self, key: str) -> bytes | None:
        return self.kv.get(key)

    async def mget(self, keys: list[str]) -> list[bytes | None]:
        return [self.kv.get(k) for k in keys]

    async def incr(self, key: str) -> int:
        current = int(self.kv.get(key, b"0").decode("utf-8"))
        current += 1
        self.kv[key] = str(current).encode("utf-8")
        return current

    async def expire(self, key: str, ttl: int) -> bool:
        self.ttls[key] = ttl
        return True

    async def sadd(self, key: str, *values: str | bytes) -> int:
        bucket = self.sets.setdefault(key, set())
        added = 0
        for v in values:
            raw = v.encode("utf-8") if isinstance(v, str) else bytes(v)
            if raw not in bucket:
                bucket.add(raw)
                added += 1
        return added

    async def smembers(self, key: str) -> set[bytes]:
        return set(self.sets.get(key, set()))

    async def delete(self, *keys: str) -> int:
        deleted = 0
        for k in keys:
            if k in self.kv:
                del self.kv[k]
                deleted += 1
            if k in self.sets:
                del self.sets[k]
                deleted += 1
            self.ttls.pop(k, None)
        return deleted


def test_encrypted_vault_roundtrip_and_zero_plaintext_at_rest() -> None:
    store = InMemoryVaultStore()
    vault = ManeeVault(store=store, encryption_key=Fernet.generate_key())

    raw_text = (
        "مرحباً، اسمي أحمد عبد الرحمن السعيد، رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥، "
        "الإقامة 2023456789، الآيبان SA03 8000 0000 6080 1016 7519، "
        "وجوالي +20 100 123 4567."
    )
    res = vault.anonymize(raw_text, session_id="sess-1")

    assert "<AR_NAME_1>" in res.anonymized_text
    assert "<EG_NATIONAL_ID_1>" in res.anonymized_text
    assert "<SA_IQAMA_1>" in res.anonymized_text
    assert "<IBAN_1>" in res.anonymized_text
    assert "<AR_PHONE_1>" in res.anonymized_text

    # Verify zero plaintext PII exists anywhere inside anonymized output or internal store
    sensitive_values = [
        "أحمد عبد الرحمن السعيد",
        "٢٩٩٠١٠١٠١١٢٣٤٥",
        "29901010112345",
        "2023456789",
        "SA03 8000 0000 6080 1016 7519",
        "SA0380000000608010167519",
        "+20 100 123 4567",
        "+201001234567",
    ]
    store_dump = repr(store._values) + repr(store._fingerprints) + repr(store._counters)
    for secret in sensitive_values:
        assert secret not in res.anonymized_text
        assert secret not in store_dump
        assert secret.encode("utf-8") not in store_dump.encode("utf-8")

    # Exact lossless restoration
    restored = vault.deanonymize(res.anonymized_text, session_id="sess-1")
    assert restored == raw_text


def test_deterministic_session_scoped_tokens_and_isolation() -> None:
    vault = ManeeVault()

    # Same Egyptian National ID in Eastern Arabic & ASCII within same session -> same token!
    r1 = vault.anonymize("رقمي ٢٩٩٠١٠١٠١١٢٣٤٥ وأكرره 29901010112345", session_id="s-a")
    assert r1.anonymized_text == "رقمي <EG_NATIONAL_ID_1> وأكرره <EG_NATIONAL_ID_1>"

    # Follow-up turn in same session reuses <EG_NATIONAL_ID_1>
    r2 = vault.anonymize("تأكيد الرقم 29901010112345", session_id="s-a")
    assert r2.anonymized_text == "تأكيد الرقم <EG_NATIONAL_ID_1>"

    # Different session cannot decrypt s-a's token
    assert vault.deanonymize("<EG_NATIONAL_ID_1>", session_id="s-b") == "<EG_NATIONAL_ID_1>"

    # Deleting session removes decryption capability
    vault.delete_session("s-a")
    assert vault.deanonymize("<EG_NATIONAL_ID_1>", session_id="s-a") == "<EG_NATIONAL_ID_1>"


def test_in_memory_vault_ttl_expiration_deterministic_clock() -> None:
    now = 1000.0

    def fake_clock() -> float:
        return now

    store = InMemoryVaultStore(clock=fake_clock)
    vault = ManeeVault(store=store, default_ttl_seconds=30.0)

    masked = vault.anonymize("الهوية 1023456781", session_id="ttl-test")
    assert masked.anonymized_text == "الهوية <SA_NATIONAL_ID_1>"
    assert vault.deanonymize(masked.anonymized_text, session_id="ttl-test") == "الهوية 1023456781"

    # Advance past TTL -> token expires and cannot be decrypted
    now += 31.0
    assert (
        vault.deanonymize(masked.anonymized_text, session_id="ttl-test")
        == "الهوية <SA_NATIONAL_ID_1>"
    )
    assert store.purge_expired() >= 0


async def test_in_memory_vault_real_ttl_expiration_async() -> None:
    vault = ManeeVault(default_ttl_seconds=0.05)
    masked = await vault.aanonymize("الإقامة 2023456789", session_id="short-ttl")
    assert await vault.adeanonymize(masked.anonymized_text, session_id="short-ttl") == "الإقامة 2023456789"

    await asyncio.sleep(0.08)
    assert (
        await vault.adeanonymize(masked.anonymized_text, session_id="short-ttl")
        == "الإقامة <SA_IQAMA_1>"
    )


async def test_redis_vault_store_roundtrip_encryption_and_cleanup() -> None:
    fake_redis = FakeAsyncRedis()
    redis_store = RedisVaultStore(client=fake_redis, key_prefix="test:manee")
    vault = ManeeVault(store=redis_store, default_ttl_seconds=120.0)

    raw_text = "العميل أحمد علي، IBAN: EG380019000500000000263180002، هاتف +966551234567"
    masked = await vault.aanonymize(raw_text, session_id="redis-sess")

    assert "<AR_NAME_1>" in masked.anonymized_text
    assert "<IBAN_1>" in masked.anonymized_text
    assert "<AR_PHONE_1>" in masked.anonymized_text

    # Confirm zero plaintext inside Redis keys or values and TTL was configured
    all_redis_data = repr(fake_redis.kv) + repr(fake_redis.sets)
    assert "EG380019000500000000263180002" not in all_redis_data
    assert "+966551234567" not in all_redis_data
    assert "أحمد علي" not in all_redis_data
    assert all(ttl == 120 for ttl in fake_redis.ttls.values())

    # Round-trip restoration
    restored = await vault.adeanonymize(masked.anonymized_text, session_id="redis-sess")
    assert restored == raw_text

    # Session deletion cleans all Redis keys
    await vault.adelete_session("redis-sess")
    assert fake_redis.kv == {}
    assert fake_redis.sets == {}


def test_stream_deanonymizer_splits_across_tiny_chunks_and_edge_cases() -> None:
    vault = PIIVault()
    masked = vault.anonymize(
        "اسمي أحمد عبد الرحمن، رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥ والآيبان AE070331234567890123456",
        session_id="stream-1",
    )
    assert "<AR_NAME_1>" in masked.anonymized_text
    assert "<EG_NATIONAL_ID_1>" in masked.anonymized_text
    assert "<IBAN_1>" in masked.anonymized_text

    # Simulate LLM response with placeholders split across 3+ tiny SSE chunks + false '<' & HTML
    chunks = [
        "مرحباً <b><AR_NA",
        "ME_",
        "1></b>! تم التحقق من ",
        "<EG_NAT",
        "IONAL",
        "_ID_",
        "1> والحساب <",
        "IB",
        "AN_1> بشرط x < 5 و y <",
    ]
    streamer = StreamDeanonymizer(vault, session_id="stream-1")
    output = "".join(streamer.stream(chunks))
    assert output == (
        "مرحباً <b>أحمد عبد الرحمن</b>! تم التحقق من "
        "٢٩٩٠١٠١٠١١٢٣٤٥ والحساب AE070331234567890123456 بشرط x < 5 و y <"
    )

    # Extreme test: 1-character-at-a-time streaming
    full_response = "الاسم <AR_NAME_1> < <EG_NATIONAL_ID_1> <UNKNOWN_99>"
    one_char_stream = StreamDeanonymizer(vault, session_id="stream-1")
    char_output = "".join(one_char_stream.stream(list(full_response)))
    assert char_output == "الاسم أحمد عبد الرحمن < ٢٩٩٠١٠١٠١١٢٣٤٥ <UNKNOWN_99>"


async def test_async_stream_deanonymizer_with_redis_store() -> None:
    fake_redis = FakeAsyncRedis()
    guard = ManeeGuard(store=RedisVaultStore(client=fake_redis))

    masked = await guard.aprotect("رقمي القومي 29901010112345", session_id="sse-1")
    assert masked.anonymized_text == "رقمي القومي <EG_NATIONAL_ID_1>"

    async def sse_source() -> AsyncIterator[str]:
        for part in ["تم ", "استلام ", "<EG_", "NATIONAL", "_ID_1", "> بنجاح"]:
            yield part

    restored_parts = [chunk async for chunk in guard.astream_restore(sse_source(), session_id="sse-1")]
    assert "".join(restored_parts) == "تم استلام 29901010112345 بنجاح"


def test_sdk_three_line_ergonomics_and_invalid_key_fail_closed() -> None:
    # 3-line SDK usage via ManeeGuard
    guard = ManeeGuard()
    masked = guard.protect("العميل خالد بن الوليد، هاتفه 01012345678", session_id="s3")
    restored = guard.restore(f"أهلاً {masked.anonymized_text}", session_id="s3")
    assert restored == "أهلاً العميل خالد بن الوليد، هاتفه 01012345678"

    # Fail closed on malformed encryption key
    with pytest.raises((ValueError, TypeError)):
        ManeeVault(encryption_key="not-a-valid-fernet-key")

    # Sync call on async-only Redis store fails explicitly with TypeError
    redis_vault = ManeeVault(store=RedisVaultStore(client=FakeAsyncRedis()))
    with pytest.raises(TypeError):
        redis_vault.anonymize("29901010112345")


def test_empty_text_handling() -> None:
    vault = ManeeVault()
    res = vault.anonymize("", session_id="empty")
    assert res.anonymized_text == ""
    assert res.entity_count == 0
    assert vault.deanonymize("", session_id="empty") == ""


def test_stream_flush_incomplete_token_prefix_without_data_loss() -> None:
    vault = PIIVault()
    streamer = StreamDeanonymizer(vault, session_id="eof")
    assert streamer.process_chunk("value <EG_NAT") == "value "
    assert streamer.flush() == "<EG_NAT"
    # Second flush is idempotent
    assert streamer.flush() == ""
    # Confirm internal state clean
    out: Any = streamer.process_chunk("ok")
    assert out == "ok"
