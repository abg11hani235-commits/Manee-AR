"""Reversible Fernet-encrypted PII Vault, pluggable stores, and streaming-safe deanonymizer."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from manee.pii.detectors import MENAPIIDetector
from manee.pii.models import AnonymizationResult, EntityType, PIIMatch, VaultRedaction

_ENTITY_PREFIXES: tuple[str, ...] = tuple(f"<{entity.value}_" for entity in EntityType)
_TOKEN_RE = re.compile(
    r"<(?:" + "|".join(re.escape(entity.value) for entity in EntityType) + r")_\d+>"
)
_MAX_TOKEN_LEN = max(len(prefix) for prefix in _ENTITY_PREFIXES) + 12


def _is_possible_token_prefix(candidate: str) -> bool:
    """Return True if *candidate* could still become a valid Manee placeholder token."""
    if not candidate.startswith("<") or len(candidate) > _MAX_TOKEN_LEN:
        return False
    for prefix in _ENTITY_PREFIXES:
        if prefix.startswith(candidate):
            return True
        if candidate.startswith(prefix):
            suffix = candidate[len(prefix) :]
            return len(suffix) > 0 and suffix.isascii() and suffix.isdigit()
    return False


class BaseVaultStore(ABC):
    """Abstract encrypted storage backend for session-scoped PII tokens."""

    @abstractmethod
    async def put(
        self,
        session_id: str,
        token: str,
        encrypted_value: bytes,
        ttl_seconds: float,
    ) -> None:
        """Persist an encrypted value for *(session_id, token)* with TTL."""

    @abstractmethod
    async def get(self, session_id: str, token: str) -> bytes | None:
        """Retrieve an encrypted value for *(session_id, token)*, or None if missing/expired."""

    @abstractmethod
    async def get_all(self, session_id: str) -> dict[str, bytes]:
        """Return all active `{token: encrypted_value}` mappings for *session_id*."""

    @abstractmethod
    async def get_token_by_fingerprint(self, session_id: str, fingerprint: str) -> str | None:
        """Look up an existing session token by keyed HMAC fingerprint."""

    @abstractmethod
    async def set_fingerprint(
        self,
        session_id: str,
        fingerprint: str,
        token: str,
        ttl_seconds: float,
    ) -> None:
        """Associate a keyed HMAC fingerprint with a deterministic session token."""

    @abstractmethod
    async def next_counter(
        self,
        session_id: str,
        entity_type: str,
        ttl_seconds: float,
    ) -> int:
        """Atomically increment and return the 1-based counter for *(session_id, entity_type)*."""

    @abstractmethod
    async def delete_session(self, session_id: str) -> None:
        """Delete all stored entries associated with *session_id*."""


class InMemoryVaultStore(BaseVaultStore):
    """Thread-safe in-memory encrypted vault store with monotonic-clock TTL expiration."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.RLock()
        self._values: dict[str, dict[str, tuple[bytes, float]]] = {}
        self._fingerprints: dict[str, dict[str, tuple[str, float]]] = {}
        self._counters: dict[str, dict[str, tuple[int, float]]] = {}

    def _is_expired(self, expires_at: float) -> bool:
        return self._clock() >= expires_at

    def purge_expired(self) -> int:
        """Remove all expired entries across all sessions and return the count removed."""
        removed = 0
        now = self._clock()
        with self._lock:
            for mapping in (self._values, self._fingerprints, self._counters):
                empty_sessions: list[str] = []
                for sid, bucket in mapping.items():
                    expired_keys = [k for k, (_, exp) in bucket.items() if now >= exp]
                    for k in expired_keys:
                        del bucket[k]
                        removed += 1
                    if not bucket:
                        empty_sessions.append(sid)
                for sid in empty_sessions:
                    del mapping[sid]
        return removed

    # --- Synchronous fast-path methods (used by sync SDK calls) ---

    def put_sync(
        self,
        session_id: str,
        token: str,
        encrypted_value: bytes,
        ttl_seconds: float,
    ) -> None:
        expires_at = self._clock() + max(0.0, ttl_seconds)
        with self._lock:
            self._values.setdefault(session_id, {})[token] = (encrypted_value, expires_at)

    def get_sync(self, session_id: str, token: str) -> bytes | None:
        with self._lock:
            bucket = self._values.get(session_id)
            if not bucket or token not in bucket:
                return None
            value, expires_at = bucket[token]
            if self._is_expired(expires_at):
                del bucket[token]
                if not bucket:
                    del self._values[session_id]
                return None
            return value

    def get_all_sync(self, session_id: str) -> dict[str, bytes]:
        with self._lock:
            bucket = self._values.get(session_id)
            if not bucket:
                return {}
            now = self._clock()
            active: dict[str, bytes] = {}
            expired_keys: list[str] = []
            for token, (value, expires_at) in bucket.items():
                if now >= expires_at:
                    expired_keys.append(token)
                else:
                    active[token] = value
            for token in expired_keys:
                del bucket[token]
            if not bucket:
                del self._values[session_id]
            return active

    def get_token_by_fingerprint_sync(self, session_id: str, fingerprint: str) -> str | None:
        with self._lock:
            bucket = self._fingerprints.get(session_id)
            if not bucket or fingerprint not in bucket:
                return None
            token, expires_at = bucket[fingerprint]
            if self._is_expired(expires_at):
                del bucket[fingerprint]
                if not bucket:
                    del self._fingerprints[session_id]
                return None
            # Verify the underlying token value has not expired independently
            if self.get_sync(session_id, token) is None:
                del bucket[fingerprint]
                return None
            return token

    def set_fingerprint_sync(
        self,
        session_id: str,
        fingerprint: str,
        token: str,
        ttl_seconds: float,
    ) -> None:
        expires_at = self._clock() + max(0.0, ttl_seconds)
        with self._lock:
            self._fingerprints.setdefault(session_id, {})[fingerprint] = (token, expires_at)

    def next_counter_sync(
        self,
        session_id: str,
        entity_type: str,
        ttl_seconds: float,
    ) -> int:
        expires_at = self._clock() + max(0.0, ttl_seconds)
        with self._lock:
            bucket = self._counters.setdefault(session_id, {})
            existing = bucket.get(entity_type)
            next_val = 1 if existing is None or self._is_expired(existing[1]) else existing[0] + 1
            bucket[entity_type] = (next_val, expires_at)
            return next_val

    def delete_session_sync(self, session_id: str) -> None:
        with self._lock:
            self._values.pop(session_id, None)
            self._fingerprints.pop(session_id, None)
            self._counters.pop(session_id, None)

    # --- Async BaseVaultStore interface ---

    async def put(
        self,
        session_id: str,
        token: str,
        encrypted_value: bytes,
        ttl_seconds: float,
    ) -> None:
        self.put_sync(session_id, token, encrypted_value, ttl_seconds)

    async def get(self, session_id: str, token: str) -> bytes | None:
        return self.get_sync(session_id, token)

    async def get_all(self, session_id: str) -> dict[str, bytes]:
        return self.get_all_sync(session_id)

    async def get_token_by_fingerprint(self, session_id: str, fingerprint: str) -> str | None:
        return self.get_token_by_fingerprint_sync(session_id, fingerprint)

    async def set_fingerprint(
        self,
        session_id: str,
        fingerprint: str,
        token: str,
        ttl_seconds: float,
    ) -> None:
        self.set_fingerprint_sync(session_id, fingerprint, token, ttl_seconds)

    async def next_counter(
        self,
        session_id: str,
        entity_type: str,
        ttl_seconds: float,
    ) -> int:
        return self.next_counter_sync(session_id, entity_type, ttl_seconds)

    async def delete_session(self, session_id: str) -> None:
        self.delete_session_sync(session_id)


class RedisVaultStore(BaseVaultStore):
    """Production async Redis vault store (stores only Fernet ciphertexts & HMAC hashes)."""

    def __init__(self, client: Any, *, key_prefix: str = "manee:vault") -> None:
        self._client = client
        self._prefix = key_prefix.rstrip(":")

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        key_prefix: str = "manee:vault",
        **kwargs: Any,
    ) -> RedisVaultStore:
        """Create a `RedisVaultStore` from a Redis connection URL using `redis.asyncio`."""
        try:
            import redis.asyncio as aioredis
        except ImportError as exc:
            raise ImportError(
                "The 'redis' package is required for RedisVaultStore. "
                "Install it with: pip install 'manee[redis]'"
            ) from exc

        client = aioredis.from_url(url, decode_responses=False, **kwargs)
        return cls(client=client, key_prefix=key_prefix)

    @staticmethod
    def _ttl_int(ttl_seconds: float) -> int:
        return max(1, int(math.ceil(ttl_seconds)))

    def _val_key(self, session_id: str, token: str) -> str:
        return f"{self._prefix}:{session_id}:val:{token}"

    def _fp_key(self, session_id: str, fingerprint: str) -> str:
        return f"{self._prefix}:{session_id}:fp:{fingerprint}"

    def _cnt_key(self, session_id: str, entity_type: str) -> str:
        return f"{self._prefix}:{session_id}:cnt:{entity_type}"

    def _tokens_set_key(self, session_id: str) -> str:
        return f"{self._prefix}:{session_id}:tokens"

    def _session_keys_set_key(self, session_id: str) -> str:
        return f"{self._prefix}:{session_id}:keys"

    @staticmethod
    def _to_bytes(value: Any) -> bytes:
        if isinstance(value, bytes):
            return value
        if isinstance(value, bytearray):
            return bytes(value)
        if isinstance(value, str):
            return value.encode("utf-8")
        raise TypeError(f"Unsupported value type returned from Redis: {type(value)!r}")

    @staticmethod
    def _to_str(value: Any) -> str:
        if isinstance(value, str):
            return value
        if isinstance(value, (bytes, bytearray)):
            return bytes(value).decode("utf-8")
        raise TypeError(f"Unsupported string type returned from Redis: {type(value)!r}")

    async def put(
        self,
        session_id: str,
        token: str,
        encrypted_value: bytes,
        ttl_seconds: float,
    ) -> None:
        ttl = self._ttl_int(ttl_seconds)
        val_key = self._val_key(session_id, token)
        tokens_key = self._tokens_set_key(session_id)
        keys_key = self._session_keys_set_key(session_id)

        await self._client.set(val_key, encrypted_value, ex=ttl)
        await self._client.sadd(tokens_key, token)
        await self._client.expire(tokens_key, ttl)
        await self._client.sadd(keys_key, val_key)
        await self._client.expire(keys_key, ttl)

    async def get(self, session_id: str, token: str) -> bytes | None:
        raw = await self._client.get(self._val_key(session_id, token))
        if raw is None:
            return None
        return self._to_bytes(raw)

    async def get_all(self, session_id: str) -> dict[str, bytes]:
        members = await self._client.smembers(self._tokens_set_key(session_id))
        if not members:
            return {}
        tokens = [self._to_str(m) for m in members]
        keys = [self._val_key(session_id, token) for token in tokens]
        raw_values = await self._client.mget(keys)
        result: dict[str, bytes] = {}
        for token, raw in zip(tokens, raw_values, strict=True):
            if raw is not None:
                result[token] = self._to_bytes(raw)
        return result

    async def get_token_by_fingerprint(self, session_id: str, fingerprint: str) -> str | None:
        raw = await self._client.get(self._fp_key(session_id, fingerprint))
        if raw is None:
            return None
        token = self._to_str(raw)
        # Ensure the associated encrypted value still exists
        if await self.get(session_id, token) is None:
            return None
        return token

    async def set_fingerprint(
        self,
        session_id: str,
        fingerprint: str,
        token: str,
        ttl_seconds: float,
    ) -> None:
        ttl = self._ttl_int(ttl_seconds)
        fp_key = self._fp_key(session_id, fingerprint)
        keys_key = self._session_keys_set_key(session_id)

        await self._client.set(fp_key, token.encode("utf-8"), ex=ttl)
        await self._client.sadd(keys_key, fp_key)
        await self._client.expire(keys_key, ttl)

    async def next_counter(
        self,
        session_id: str,
        entity_type: str,
        ttl_seconds: float,
    ) -> int:
        ttl = self._ttl_int(ttl_seconds)
        cnt_key = self._cnt_key(session_id, entity_type)
        keys_key = self._session_keys_set_key(session_id)

        count = int(await self._client.incr(cnt_key))
        await self._client.expire(cnt_key, ttl)
        await self._client.sadd(keys_key, cnt_key)
        await self._client.expire(keys_key, ttl)
        return count

    async def delete_session(self, session_id: str) -> None:
        tokens_key = self._tokens_set_key(session_id)
        keys_key = self._session_keys_set_key(session_id)
        tracked = await self._client.smembers(keys_key)
        keys_to_delete = [self._to_str(k) for k in tracked]
        keys_to_delete.extend([tokens_key, keys_key])
        if keys_to_delete:
            await self._client.delete(*keys_to_delete)


class PIIVault:
    """Reversible Fernet-encrypted vault for anonymizing and restoring MENA PII."""

    def __init__(
        self,
        *,
        store: BaseVaultStore | None = None,
        detector: MENAPIIDetector | None = None,
        encryption_key: bytes | str | None = None,
        default_ttl_seconds: float = 3600.0,
    ) -> None:
        if encryption_key is None:
            key_bytes = Fernet.generate_key()
        elif isinstance(encryption_key, str):
            key_bytes = encryption_key.encode("ascii")
        elif isinstance(encryption_key, bytes):
            key_bytes = encryption_key
        else:
            raise TypeError("encryption_key must be bytes, str, or None")

        self._fernet = Fernet(key_bytes)
        self._hmac_key = hashlib.sha256(b"manee:vault:hmac:" + key_bytes).digest()
        self.store: BaseVaultStore = store if store is not None else InMemoryVaultStore()
        self.detector: MENAPIIDetector = detector or MENAPIIDetector()
        self.default_ttl_seconds = float(default_ttl_seconds)

    def _fingerprint(self, session_id: str, entity_type: EntityType, normalized_value: str) -> str:
        payload = f"{session_id}\x00{entity_type.value}\x00{normalized_value}".encode()
        return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()

    def _encrypt(self, plaintext: str) -> bytes:
        return self._fernet.encrypt(plaintext.encode("utf-8"))

    def _decrypt(self, ciphertext: bytes) -> str | None:
        try:
            return self._fernet.decrypt(ciphertext).decode("utf-8")
        except InvalidToken:
            return None

    def _require_sync_store(self) -> InMemoryVaultStore:
        if isinstance(self.store, InMemoryVaultStore):
            return self.store
        raise TypeError(
            f"Synchronous vault methods require InMemoryVaultStore; "
            f"use async methods (aanonymize / adeanonymize) with {type(self.store).__name__}."
        )

    @staticmethod
    def _apply_replacements(text: str, spans_and_tokens: list[tuple[PIIMatch, str]]) -> str:
        if not spans_and_tokens:
            return text
        parts: list[str] = []
        cursor = 0
        for match, token in spans_and_tokens:
            parts.append(text[cursor : match.start])
            parts.append(token)
            cursor = match.end
        parts.append(text[cursor:])
        return "".join(parts)

    # --- Synchronous API (InMemoryVaultStore) ---

    def anonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Detect and replace PII spans with encrypted session-scoped placeholder tokens."""
        store = self._require_sync_store()
        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        t0 = time.perf_counter()

        matches = self.detector.detect(text)
        spans_and_tokens: list[tuple[PIIMatch, str]] = []
        redactions: list[VaultRedaction] = []

        for match in matches:
            fp = self._fingerprint(session_id, match.entity_type, match.normalized_value)
            token = store.get_token_by_fingerprint_sync(session_id, fp)
            if token is None:
                counter = store.next_counter_sync(session_id, match.entity_type.value, ttl)
                token = f"<{match.entity_type.value}_{counter}>"
                store.put_sync(session_id, token, self._encrypt(match.text), ttl)
                store.set_fingerprint_sync(session_id, fp, token, ttl)

            spans_and_tokens.append((match, token))
            redactions.append(
                VaultRedaction(
                    token=token,
                    entity_type=match.entity_type,
                    start=match.start,
                    end=match.end,
                    confidence=match.confidence,
                    detector=match.detector,
                    metadata=match.metadata,
                )
            )

        anonymized_text = self._apply_replacements(text, spans_and_tokens)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return AnonymizationResult(
            session_id=session_id,
            anonymized_text=anonymized_text,
            redactions=redactions,
            latency_ms=latency_ms,
        )

    def resolve_token_sync(self, session_id: str, token: str) -> str | None:
        """Decrypt a single placeholder token for *session_id*, or return None if missing/expired."""
        store = self._require_sync_store()
        encrypted = store.get_sync(session_id, token)
        if encrypted is None:
            return None
        return self._decrypt(encrypted)

    def deanonymize(self, text: str, *, session_id: str = "default") -> str:
        """Restore all active session placeholder tokens in *text* back to original values."""
        store = self._require_sync_store()
        if "<" not in text:
            return text

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            encrypted = store.get_sync(session_id, token)
            if encrypted is None:
                return token
            decrypted = self._decrypt(encrypted)
            return decrypted if decrypted is not None else token

        return _TOKEN_RE.sub(_replace, text)

    def delete_session(self, session_id: str) -> None:
        """Delete all encrypted vault entries for *session_id* synchronously."""
        store = self._require_sync_store()
        store.delete_session_sync(session_id)

    # --- Asynchronous API (InMemoryVaultStore & RedisVaultStore) ---

    async def aanonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Async variant of `anonymize` supporting both in-memory and Redis vault stores."""
        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        t0 = time.perf_counter()

        matches = self.detector.detect(text)
        spans_and_tokens: list[tuple[PIIMatch, str]] = []
        redactions: list[VaultRedaction] = []

        for match in matches:
            fp = self._fingerprint(session_id, match.entity_type, match.normalized_value)
            token = await self.store.get_token_by_fingerprint(session_id, fp)
            if token is None:
                counter = await self.store.next_counter(session_id, match.entity_type.value, ttl)
                token = f"<{match.entity_type.value}_{counter}>"
                await self.store.put(session_id, token, self._encrypt(match.text), ttl)
                await self.store.set_fingerprint(session_id, fp, token, ttl)

            spans_and_tokens.append((match, token))
            redactions.append(
                VaultRedaction(
                    token=token,
                    entity_type=match.entity_type,
                    start=match.start,
                    end=match.end,
                    confidence=match.confidence,
                    detector=match.detector,
                    metadata=match.metadata,
                )
            )

        anonymized_text = self._apply_replacements(text, spans_and_tokens)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return AnonymizationResult(
            session_id=session_id,
            anonymized_text=anonymized_text,
            redactions=redactions,
            latency_ms=latency_ms,
        )

    async def aresolve_token(self, session_id: str, token: str) -> str | None:
        """Async decryption lookup for a single placeholder token."""
        encrypted = await self.store.get(session_id, token)
        if encrypted is None:
            return None
        return self._decrypt(encrypted)

    async def adeanonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        json_escape_values: bool = False,
    ) -> str:
        """Async variant of `deanonymize` restoring placeholders across any `BaseVaultStore`."""
        if "<" not in text:
            return text

        token_matches = list(_TOKEN_RE.finditer(text))
        if not token_matches:
            return text

        unique_tokens = {m.group(0) for m in token_matches}
        resolved: dict[str, str] = {}
        for token in unique_tokens:
            value = await self.aresolve_token(session_id, token)
            if value is not None:
                resolved[token] = (
                    json.dumps(value, ensure_ascii=False)[1:-1] if json_escape_values else value
                )

        if not resolved:
            return text

        return _TOKEN_RE.sub(lambda m: resolved.get(m.group(0), m.group(0)), text)

    async def adelete_session(self, session_id: str) -> None:
        """Async session cleanup across any `BaseVaultStore`."""
        await self.store.delete_session(session_id)


class StreamDeanonymizer:
    """Chunk-boundary-safe SSE streaming deanonymizer.

    Buffers only potential placeholder prefixes (e.g., `<EG_NAT` + `IONAL_ID_` + `1>`)
    and emits non-matching text immediately with zero data loss on `flush()` / `aflush()`.
    """

    def __init__(
        self,
        vault: PIIVault,
        *,
        session_id: str = "default",
        json_escape_values: bool = False,
    ) -> None:
        self._vault = vault
        self._session_id = session_id
        self._json_escape_values = json_escape_values
        self._buffer: str = ""

    def _format_resolved(self, value: str) -> str:
        if self._json_escape_values:
            return json.dumps(value, ensure_ascii=False)[1:-1]
        return value

    def _consume_buffer_sync(self) -> str:
        out: list[str] = []
        buf = self._buffer

        while buf:
            lt_idx = buf.find("<")
            if lt_idx == -1:
                out.append(buf)
                buf = ""
                break

            if lt_idx > 0:
                out.append(buf[:lt_idx])
                buf = buf[lt_idx:]

            # buf now starts with '<'
            gt_idx = buf.find(">", 1)
            next_lt = buf.find("<", 1)

            if next_lt != -1 and (gt_idx == -1 or next_lt < gt_idx):
                # Another '<' appears before any '>', so the first '<' cannot form a valid token
                out.append(buf[:next_lt])
                buf = buf[next_lt:]
                continue

            if gt_idx != -1:
                candidate = buf[: gt_idx + 1]
                if _TOKEN_RE.fullmatch(candidate):
                    resolved = self._vault.resolve_token_sync(self._session_id, candidate)
                    out.append(self._format_resolved(resolved) if resolved is not None else candidate)
                else:
                    out.append(candidate)
                buf = buf[gt_idx + 1 :]
                continue

            # No '>' yet: keep buffering only if buf is a valid prefix of a placeholder token
            if _is_possible_token_prefix(buf):
                break

            # Cannot possibly become a Manee placeholder -> emit '<' and continue scanning
            out.append(buf[0])
            buf = buf[1:]

        self._buffer = buf
        return "".join(out)

    async def _consume_buffer_async(self) -> str:
        out: list[str] = []
        buf = self._buffer

        while buf:
            lt_idx = buf.find("<")
            if lt_idx == -1:
                out.append(buf)
                buf = ""
                break

            if lt_idx > 0:
                out.append(buf[:lt_idx])
                buf = buf[lt_idx:]

            gt_idx = buf.find(">", 1)
            next_lt = buf.find("<", 1)

            if next_lt != -1 and (gt_idx == -1 or next_lt < gt_idx):
                out.append(buf[:next_lt])
                buf = buf[next_lt:]
                continue

            if gt_idx != -1:
                candidate = buf[: gt_idx + 1]
                if _TOKEN_RE.fullmatch(candidate):
                    resolved = await self._vault.aresolve_token(self._session_id, candidate)
                    out.append(self._format_resolved(resolved) if resolved is not None else candidate)
                else:
                    out.append(candidate)
                buf = buf[gt_idx + 1 :]
                continue

            if _is_possible_token_prefix(buf):
                break

            out.append(buf[0])
            buf = buf[1:]

        self._buffer = buf
        return "".join(out)

    def process_chunk(self, chunk: str) -> str:
        """Process one incoming text chunk synchronously and emit ready output."""
        if not chunk:
            return ""
        self._buffer += chunk
        return self._consume_buffer_sync()

    def flush(self) -> str:
        """Flush any remaining buffered characters at end-of-stream synchronously."""
        if not self._buffer:
            return ""
        rem = self._buffer
        self._buffer = ""
        return rem

    def stream(self, chunks: Iterable[str]) -> Iterator[str]:
        """Yield deanonymized text chunks from a synchronous iterable of SSE chunks."""
        for chunk in chunks:
            emitted = self.process_chunk(chunk)
            if emitted:
                yield emitted
        tail = self.flush()
        if tail:
            yield tail

    async def aprocess_chunk(self, chunk: str) -> str:
        """Process one incoming text chunk asynchronously and emit ready output."""
        if not chunk:
            return ""
        self._buffer += chunk
        return await self._consume_buffer_async()

    async def aflush(self) -> str:
        """Flush any remaining buffered characters at end-of-stream asynchronously."""
        return self.flush()

    async def astream(self, chunks: AsyncIterable[str]) -> AsyncIterator[str]:
        """Yield deanonymized text chunks from an async iterable of SSE chunks."""
        async for chunk in chunks:
            emitted = await self.aprocess_chunk(chunk)
            if emitted:
                yield emitted
        tail = await self.aflush()
        if tail:
            yield tail
