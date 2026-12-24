"""Latency benchmarks verifying strict sub-15ms MENA PII anonymization target."""

from __future__ import annotations

import statistics
import time

from manee import ManeeVault

REALISTIC_ARABIC_SUPPORT_PARAGRAPH = (
    "السلام عليكم ورحمة الله وبركاته،\n"
    "اسمي أَحْمَدُ عبدُ الرحمن السعيد، وأتواصل معكم بخصوص تحديث بيانات حسابي البنكي "
    "وتفعيل خدمة التحويل الدولي. رقمي القومي المصري هو ٢٩٩٠١٠١٠١١٢٣٤٥، "
    "كما أنني أحمل إقامة سعودية رقم 2023456789 وهوية إماراتية رقم 784-1992-1234567-4.\n"
    "يرجى ربط الحساب البنكي المصري EG380019000500000000263180002 "
    "والحساب السعودي SA03 8000 0000 6080 1016 7519 بالبطاقة 4532-0151-1283-0366.\n"
    "يمكنكم التواصل معي عبر الهاتف المصري +20 100 123 4567 أو الجوال السعودي +966 55 123 4567 "
    "أو عبر البريد الإلكتروني ahmed.alsaeed@example.eg في أي وقت. شكراً جزيلاً لحسن تعاونكم."
)


def test_pii_anonymization_latency_under_15ms() -> None:
    vault = ManeeVault()

    # Cold first-call latency (includes first Fernet encryption & regex cache warm-up)
    cold_result = vault.anonymize(REALISTIC_ARABIC_SUPPORT_PARAGRAPH, session_id="bench-cold")
    assert cold_result.entity_count == 10
    assert cold_result.latency_ms < 15.0, (
        f"Cold PII anonymization took {cold_result.latency_ms:.3f}ms (target < 15.0ms)"
    )

    # Warm steady-state latency across 50 distinct sessions (each triggers full encryption)
    warm_latencies_ms: list[float] = []
    for i in range(50):
        t0 = time.perf_counter()
        res = vault.anonymize(REALISTIC_ARABIC_SUPPORT_PARAGRAPH, session_id=f"bench-{i}")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res.entity_count == 10
        warm_latencies_ms.append(elapsed_ms)

    warm_latencies_ms.sort()
    p95_ms = warm_latencies_ms[int(len(warm_latencies_ms) * 0.95)]
    median_ms = statistics.median(warm_latencies_ms)

    assert median_ms < 15.0, f"Median latency {median_ms:.3f}ms exceeded 15ms"
    assert p95_ms < 15.0, f"p95 latency {p95_ms:.3f}ms exceeded 15ms"
