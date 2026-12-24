"""Isolated Prometheus metrics registry for the Manee Guardrails Proxy."""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)


class ManeeMetrics:
    """Prometheus telemetry bound to an isolated `CollectorRegistry`."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests_total = Counter(
            "manee_requests_total",
            "Total requests processed by Manee guardrails.",
            labelnames=("endpoint", "action"),
            registry=self.registry,
        )
        self.blocked_injections_total = Counter(
            "manee_blocked_injections_total",
            "Total prompt injection attempts blocked by Manee.",
            labelnames=("dialect", "category"),
            registry=self.registry,
        )
        self.pii_entities_protected_total = Counter(
            "manee_pii_entities_protected_total",
            "Total MENA PII entities masked and encrypted into the vault.",
            labelnames=("entity_type",),
            registry=self.registry,
        )
        self.overhead_seconds = Histogram(
            "manee_overhead_seconds",
            "Guardrail inspection and PII anonymization latency overhead in seconds.",
            labelnames=("endpoint",),
            buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.015, 0.025, 0.05, 0.1, 0.25),
            registry=self.registry,
        )

    def observe_request(
        self,
        *,
        endpoint: str,
        action: str,
        overhead_ms: float,
        dialect_hint: str,
        matched_categories: list[str],
        pii_entity_counts: dict[str, int],
    ) -> None:
        """Record request, block, PII protection, and latency metrics."""
        self.requests_total.labels(endpoint=endpoint, action=action).inc()
        self.overhead_seconds.labels(endpoint=endpoint).observe(max(0.0, overhead_ms / 1000.0))

        if action == "BLOCK":
            categories = matched_categories or ["unknown"]
            for cat in categories:
                self.blocked_injections_total.labels(
                    dialect=dialect_hint or "unknown",
                    category=cat,
                ).inc()

        for entity_type, count in pii_entity_counts.items():
            if count > 0:
                self.pii_entities_protected_total.labels(entity_type=entity_type).inc(count)

    def render(self) -> tuple[bytes, str]:
        """Serialize isolated registry metrics in Prometheus text exposition format."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
