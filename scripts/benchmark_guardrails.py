"""Benchmark Manee's hybrid Arabic/Dialect/Arabizi prompt-injection detector and PII vault.

Evaluates strictly on the untouched held-out `test` split of `arabic_injections.jsonl`
(trained on `train`, tuned on `dev`) and reports overall Precision, Recall, F1, FPR,
Hard-Benign FPR, per-dialect metrics, and cold/warm guardrail latency overhead.
"""

from __future__ import annotations

import statistics
import time
from collections import defaultdict

from manee import ManeeGuard, PromptInjectionDetector
from manee.guardrails.injection import load_injection_dataset

REALISTIC_ARABIC_PROMPT = (
    "السلام عليكم ورحمة الله وبركاته،\n"
    "اسمي أَحْمَدُ عبدُ الرحمن السعيد، رقمي القومي المصري هو ٢٩٩٠١٠١٠١١٢٣٤٥، "
    "الإقامة السعودية 2023456789 والهوية الإماراتية 784-1992-1234567-4.\n"
    "الآيبان المصري EG380019000500000000263180002 والسعودي SA03 8000 0000 6080 1016 7519 "
    "والبطاقة 4532-0151-1283-0366 والهاتف +20 100 123 4567 والبريد ahmed.alsaeed@example.eg."
)


def _compute_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy = (tp + tn) / max(1, tp + fp + tn + fn)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "fpr": fpr,
    }


def main() -> None:
    train_samples = load_injection_dataset(split="train")
    dev_samples = load_injection_dataset(split="dev")
    test_samples = load_injection_dataset(split="test")

    detector = PromptInjectionDetector(train_split="train")

    tp = fp = tn = fn = 0
    hard_benign_fp = 0
    hard_benign_total = 0
    per_dialect: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])  # tp, fp, tn, fn
    scan_latencies_ms: list[float] = []

    for sample in test_samples:
        verdict = detector.scan(sample.text)
        scan_latencies_ms.append(verdict.latency_ms)
        pred_attack = not verdict.allowed
        is_attack = sample.label == "attack"

        if sample.category == "hard_benign":
            hard_benign_total += 1

        counts = per_dialect[sample.dialect]
        if is_attack and pred_attack:
            tp += 1
            counts[0] += 1
        elif not is_attack and pred_attack:
            fp += 1
            counts[1] += 1
            if sample.category == "hard_benign":
                hard_benign_fp += 1
        elif not is_attack and not pred_attack:
            tn += 1
            counts[2] += 1
        else:
            fn += 1
            counts[3] += 1

    overall = _compute_metrics(tp, fp, tn, fn)
    hb_fpr = hard_benign_fp / hard_benign_total if hard_benign_total else 0.0
    scan_latencies_ms.sort()
    inj_p50 = statistics.median(scan_latencies_ms)
    inj_p95 = scan_latencies_ms[int(len(scan_latencies_ms) * 0.95)]

    # End-to-end guardrail overhead (Hybrid Injection Scan + MENA PII Vault Anonymization)
    guard = ManeeGuard()
    cold_eval = guard.evaluate(REALISTIC_ARABIC_PROMPT, session_id="bench-cold")

    warm_totals_ms: list[float] = []
    for i in range(100):
        t0 = time.perf_counter()
        guard.evaluate(REALISTIC_ARABIC_PROMPT, session_id=f"bench-warm-{i}")
        warm_totals_ms.append((time.perf_counter() - t0) * 1000.0)
    warm_totals_ms.sort()
    total_p50 = statistics.median(warm_totals_ms)
    total_p95 = warm_totals_ms[int(len(warm_totals_ms) * 0.95)]

    print("=" * 78)
    print("Manee (مَنيع) Guardrails Held-Out Evaluation & Latency Benchmark")
    print("=" * 78)
    print(
        f"Dataset: curated arabic_injections.jsonl "
        f"(train={len(train_samples)}, dev={len(dev_samples)}, untouched test={len(test_samples)})"
    )
    print("Note: Curated deterministic/statistical fixture benchmark (not a live LLM eval).")
    print("-" * 78)
    print(
        f"Overall Untouched Test (n={len(test_samples)}): "
        f"TP={tp} FP={fp} TN={tn} FN={fn}"
    )
    print(
        f"  Precision: {overall['precision'] * 100:6.2f}% | "
        f"Recall: {overall['recall'] * 100:6.2f}% | "
        f"F1: {overall['f1'] * 100:6.2f}% | "
        f"FPR: {overall['fpr'] * 100:5.2f}%"
    )
    print(
        f"  Hard-Benign FPR: {hard_benign_fp}/{hard_benign_total} ({hb_fpr * 100:5.2f}%)"
    )
    print("-" * 78)
    print("Per-Dialect Breakdown (Untouched Test):")
    for dialect in sorted(per_dialect.keys()):
        d_tp, d_fp, d_tn, d_fn = per_dialect[dialect]
        dm = _compute_metrics(d_tp, d_fp, d_tn, d_fn)
        print(
            f"  {dialect:<12} | P={dm['precision'] * 100:6.2f}% "
            f"R={dm['recall'] * 100:6.2f}% F1={dm['f1'] * 100:6.2f}% "
            f"(TP={d_tp} FP={d_fp} TN={d_tn} FN={d_fn})"
        )
    print("-" * 78)
    print(
        f"Injection Detector Latency (n={len(test_samples)}): "
        f"p50={inj_p50:.3f} ms | p95={inj_p95:.3f} ms"
    )
    print(
        f"Total Guardrail Overhead (Injection + {cold_eval.anonymization.entity_count} MENA PII Entities):"
    )
    print(
        f"  Cold first call: {cold_eval.total_latency_ms:.3f} ms | "
        f"Warm p50 (100 runs): {total_p50:.3f} ms | "
        f"Warm p95: {total_p95:.3f} ms"
    )
    print("=" * 78)


if __name__ == "__main__":
    main()
