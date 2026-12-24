"""Pydantic v2 data models for Manee PII detection and vault operations."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EntityType(StrEnum):
    """Supported MENA and international PII entity categories."""

    EG_NATIONAL_ID = "EG_NATIONAL_ID"
    SA_NATIONAL_ID = "SA_NATIONAL_ID"
    SA_IQAMA = "SA_IQAMA"
    AE_EMIRATES_ID = "AE_EMIRATES_ID"
    IBAN = "IBAN"
    AR_PHONE = "AR_PHONE"
    CREDIT_CARD = "CREDIT_CARD"
    EMAIL = "EMAIL"
    AR_NAME = "AR_NAME"


class PIIMatch(BaseModel):
    """A single validated PII span anchored to exact original character offsets."""

    model_config = ConfigDict(frozen=True)

    entity_type: EntityType
    start: int = Field(ge=0, description="Inclusive start character offset in original text.")
    end: int = Field(ge=0, description="Exclusive end character offset in original text.")
    text: str = Field(description="Exact substring slice original[start:end].")
    normalized_value: str = Field(
        description="Canonical normalized form used for session-scoped deduplication."
    )
    confidence: float = Field(ge=0.0, le=1.0)
    detector: str = Field(description="Name of the detector that produced this match.")
    metadata: dict[str, Any] = Field(default_factory=dict)


class VaultRedaction(BaseModel):
    """Mapping metadata for a single redacted span (never includes plaintext in logs)."""

    model_config = ConfigDict(frozen=True)

    token: str = Field(description="Session-scoped placeholder token, e.g. <EG_NATIONAL_ID_1>.")
    entity_type: EntityType
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    confidence: float = Field(ge=0.0, le=1.0)
    detector: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AnonymizationResult(BaseModel):
    """Output of anonymizing text into the encrypted PII vault."""

    model_config = ConfigDict(frozen=True)

    session_id: str
    anonymized_text: str
    redactions: list[VaultRedaction] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)

    @property
    def entity_count(self) -> int:
        """Total number of PII spans replaced in this text."""
        return len(self.redactions)

    @property
    def tokens(self) -> list[str]:
        """List of placeholder tokens present in the redaction result."""
        return [r.token for r in self.redactions]
