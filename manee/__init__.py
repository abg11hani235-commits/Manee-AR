"""Manee (مَنيع) — Arabic AI Guardrails & MENA PII Vault."""

from manee.guardrails.injection import (
    GuardrailAction,
    GuardrailVerdict,
    PromptInjectionDetector,
)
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
from manee.sdk import GuardEvaluationResult, ManeeGuard, ManeeVault

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "AnonymizationResult",
    "ArabicNormalizer",
    "BaseVaultStore",
    "EntityType",
    "GuardEvaluationResult",
    "GuardrailAction",
    "GuardrailVerdict",
    "InMemoryVaultStore",
    "MENAPIIDetector",
    "ManeeGuard",
    "ManeeVault",
    "NormalizationOptions",
    "NormalizedText",
    "PIIMatch",
    "PIIVault",
    "PromptInjectionDetector",
    "RedisVaultStore",
    "StreamDeanonymizer",
    "VaultRedaction",
    "normalize_arabic",
    "normalize_digits",
    "resolve_conflicts",
    "transliterate_arabizi",
]
