"""Manee (مَنيع) — Arabic AI Guardrails & MENA PII Vault."""

from manee.nlp.normalizer import (
    ArabicNormalizer,
    NormalizationOptions,
    NormalizedText,
    normalize_arabic,
    normalize_digits,
    transliterate_arabizi,
)
from manee.pii.detectors import MENAPIIDetector, resolve_conflicts
from manee.pii.models import AnonymizationResult, EntityType, PIIMatch, VaultRedaction
from manee.pii.vault import (
    BaseVaultStore,
    InMemoryVaultStore,
    PIIVault,
    RedisVaultStore,
    StreamDeanonymizer,
)
from manee.sdk import ManeeGuard, ManeeVault

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AnonymizationResult",
    "ArabicNormalizer",
    "BaseVaultStore",
    "EntityType",
    "InMemoryVaultStore",
    "MENAPIIDetector",
    "ManeeGuard",
    "ManeeVault",
    "NormalizationOptions",
    "NormalizedText",
    "PIIMatch",
    "PIIVault",
    "RedisVaultStore",
    "StreamDeanonymizer",
    "VaultRedaction",
    "normalize_arabic",
    "normalize_digits",
    "resolve_conflicts",
    "transliterate_arabizi",
]
