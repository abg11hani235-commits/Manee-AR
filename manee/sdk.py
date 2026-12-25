"""High-level Python SDK facade for Manee (مَنيع)."""

from __future__ import annotations

import os
import time
from collections.abc import AsyncIterable, AsyncIterator, Iterable, Iterator

from pydantic import BaseModel, ConfigDict, Field

from manee.guardrails.injection import (
    GuardrailAction,
    GuardrailVerdict,
    PromptInjectionDetector,
)
from manee.nlp.normalizer import ArabicNormalizer, NormalizationOptions
from manee.pii.detectors import MENAPIIDetector
from manee.pii.models import AnonymizationResult, EntityType, PIIMatch
from manee.pii.vault import (
    BaseVaultStore,
    InMemoryVaultStore,
    PIIVault,
    RedisVaultStore,
    StreamDeanonymizer,
)


def _resolve_env_key(encryption_key: bytes | str | None) -> bytes | str | None:
    if encryption_key is not None:
        return encryption_key
    env_key = os.getenv("MANEE_VAULT_KEY", "").strip()
    return env_key if env_key else None


class GuardEvaluationResult(BaseModel):
    """Combined prompt-injection + MENA PII anonymization result from `ManeeGuard`."""

    model_config = ConfigDict(frozen=True)

    verdict: GuardrailVerdict
    anonymization: AnonymizationResult
    total_latency_ms: float = Field(ge=0.0)

    @property
    def allowed(self) -> bool:
        return self.verdict.allowed

    @property
    def action(self) -> GuardrailAction:
        return self.verdict.action

    @property
    def masked_text(self) -> str:
        return self.anonymization.anonymized_text


class ManeeVault:
    """Ergonomic 3-line Python SDK for MENA PII anonymization and encrypted restoration.

    Example:
        ```python
        from manee import ManeeVault

        vault = ManeeVault()
        masked = vault.anonymize("رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥", session_id="chat-1")
        restored = vault.deanonymize(masked.anonymized_text, session_id="chat-1")
        ```
    """

    def __init__(
        self,
        *,
        encryption_key: bytes | str | None = None,
        store: BaseVaultStore | None = None,
        redis_url: str | None = None,
        default_ttl_seconds: float = 3600.0,
        enabled_entities: Iterable[EntityType] | None = None,
        normalization_options: NormalizationOptions | None = None,
    ) -> None:
        resolved_store: BaseVaultStore
        if store is not None:
            resolved_store = store
        elif redis_url:
            resolved_store = RedisVaultStore.from_url(redis_url)
        else:
            resolved_store = InMemoryVaultStore()

        normalizer = ArabicNormalizer(options=normalization_options)
        detector = MENAPIIDetector(normalizer=normalizer, enabled_entities=enabled_entities)
        self._vault = PIIVault(
            store=resolved_store,
            detector=detector,
            encryption_key=_resolve_env_key(encryption_key),
            default_ttl_seconds=default_ttl_seconds,
        )

    @property
    def store(self) -> BaseVaultStore:
        """Expose the underlying encrypted vault store."""
        return self._vault.store

    @property
    def detector(self) -> MENAPIIDetector:
        """Expose the underlying MENA PII detector."""
        return self._vault.detector

    def detect(self, text: str) -> list[PIIMatch]:
        """Detect validated MENA PII entities without modifying the vault."""
        return self._vault.detector.detect(text)

    def anonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Redact PII spans into deterministic encrypted session-scoped tokens."""
        return self._vault.anonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

    def deanonymize(self, text: str, *, session_id: str = "default") -> str:
        """Restore placeholder tokens in *text* back to their original PII values."""
        return self._vault.deanonymize(text, session_id=session_id)

    async def aanonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Async anonymization supporting both InMemoryVaultStore and RedisVaultStore."""
        return await self._vault.aanonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

    async def adeanonymize(self, text: str, *, session_id: str = "default") -> str:
        """Async restoration supporting both InMemoryVaultStore and RedisVaultStore."""
        return await self._vault.adeanonymize(text, session_id=session_id)

    def create_stream_deanonymizer(
        self,
        *,
        session_id: str = "default",
        json_escape_values: bool = False,
    ) -> StreamDeanonymizer:
        """Create a streaming-safe chunk-boundary deanonymizer bound to *session_id*."""
        return StreamDeanonymizer(
            self._vault,
            session_id=session_id,
            json_escape_values=json_escape_values,
        )

    def stream_deanonymize(
        self,
        chunks: Iterable[str],
        *,
        session_id: str = "default",
    ) -> Iterator[str]:
        """Synchronously deanonymize a stream of LLM text chunks."""
        streamer = self.create_stream_deanonymizer(session_id=session_id)
        yield from streamer.stream(chunks)

    async def astream_deanonymize(
        self,
        chunks: AsyncIterable[str],
        *,
        session_id: str = "default",
    ) -> AsyncIterator[str]:
        """Asynchronously deanonymize an SSE stream of LLM text chunks."""
        streamer = self.create_stream_deanonymizer(session_id=session_id)
        async for piece in streamer.astream(chunks):
            yield piece

    def delete_session(self, session_id: str) -> None:
        """Purge all stored encrypted PII tokens for *session_id*."""
        self._vault.delete_session(session_id)

    async def adelete_session(self, session_id: str) -> None:
        """Async session purge across any vault backend."""
        await self._vault.adelete_session(session_id)


class ManeeGuard:
    """Unified Manee guardrails facade combining Dialect/Arabizi Injection Defense + PII Vault."""

    def __init__(
        self,
        *,
        vault: ManeeVault | None = None,
        injection_detector: PromptInjectionDetector | None = None,
        block_threshold: float = 0.60,
        encryption_key: bytes | str | None = None,
        store: BaseVaultStore | None = None,
        redis_url: str | None = None,
        default_ttl_seconds: float = 3600.0,
        enabled_entities: Iterable[EntityType] | None = None,
        normalization_options: NormalizationOptions | None = None,
    ) -> None:
        self.vault = vault or ManeeVault(
            encryption_key=encryption_key,
            store=store,
            redis_url=redis_url,
            default_ttl_seconds=default_ttl_seconds,
            enabled_entities=enabled_entities,
            normalization_options=normalization_options,
        )
        self.injection_detector = injection_detector or PromptInjectionDetector(
            block_threshold=block_threshold,
            normalizer=self.vault.detector.normalizer,
        )

    def scan_injection(self, text: str) -> GuardrailVerdict:
        """Run the hybrid Dialect & Arabizi prompt-injection detector on *text*."""
        return self.injection_detector.scan(text)

    def evaluate(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> GuardEvaluationResult:
        """Run both prompt-injection defense and MENA PII redaction synchronously.

        Note: PII is always masked in `anonymization.anonymized_text` even when blocked
        so callers can safely log the masked preview without leaking plaintext PII.
        """
        t0 = time.perf_counter()
        raw_verdict = self.injection_detector.scan(text)
        anon = self.vault.anonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

        if not raw_verdict.allowed:
            verdict = raw_verdict
        elif anon.entity_count > 0:
            verdict = raw_verdict.model_copy(update={"action": GuardrailAction.REDACT})
        else:
            verdict = raw_verdict

        total_ms = (time.perf_counter() - t0) * 1000.0
        return GuardEvaluationResult(
            verdict=verdict,
            anonymization=anon,
            total_latency_ms=total_ms,
        )

    async def aevaluate(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> GuardEvaluationResult:
        """Async combined prompt-injection + MENA PII redaction evaluation."""
        t0 = time.perf_counter()
        raw_verdict = self.injection_detector.scan(text)
        anon = await self.vault.aanonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

        if not raw_verdict.allowed:
            verdict = raw_verdict
        elif anon.entity_count > 0:
            verdict = raw_verdict.model_copy(update={"action": GuardrailAction.REDACT})
        else:
            verdict = raw_verdict

        total_ms = (time.perf_counter() - t0) * 1000.0
        return GuardEvaluationResult(
            verdict=verdict,
            anonymization=anon,
            total_latency_ms=total_ms,
        )

    def protect(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Protect an outgoing LLM prompt by redacting and encrypting all MENA PII."""
        return self.vault.anonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

    def anonymize(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Alias for `protect()`."""
        return self.protect(text, session_id=session_id, ttl_seconds=ttl_seconds)

    def restore(self, text: str, *, session_id: str = "default") -> str:
        """Restore masked PII placeholders in an LLM response."""
        return self.vault.deanonymize(text, session_id=session_id)

    def deanonymize(self, text: str, *, session_id: str = "default") -> str:
        """Alias for `restore()`."""
        return self.restore(text, session_id=session_id)

    async def aprotect(
        self,
        text: str,
        *,
        session_id: str = "default",
        ttl_seconds: float | None = None,
    ) -> AnonymizationResult:
        """Async version of `protect()`."""
        return await self.vault.aanonymize(text, session_id=session_id, ttl_seconds=ttl_seconds)

    async def arestore(self, text: str, *, session_id: str = "default") -> str:
        """Async version of `restore()`."""
        return await self.vault.adeanonymize(text, session_id=session_id)

    def stream_restore(
        self,
        chunks: Iterable[str],
        *,
        session_id: str = "default",
    ) -> Iterator[str]:
        """Synchronously restore placeholders across chunked LLM output."""
        yield from self.vault.stream_deanonymize(chunks, session_id=session_id)

    async def astream_restore(
        self,
        chunks: AsyncIterable[str],
        *,
        session_id: str = "default",
    ) -> AsyncIterator[str]:
        """Asynchronously restore placeholders across SSE LLM output."""
        async for piece in self.vault.astream_deanonymize(chunks, session_id=session_id):
            yield piece
