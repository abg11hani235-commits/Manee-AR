"""Zero-plaintext-PII audit log storage (in-memory & SQLite) with per-client isolation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from abc import ABC, abstractmethod
from collections import Counter, deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AuditAction = Literal["ALLOW", "BLOCK", "REDACTED"]


def redact_session_id(client_id: str, session_id: str) -> str:
    """Return a non-reversible per-client hashed session identifier for audit logs."""
    digest = hashlib.sha256(f"manee:audit-session:{client_id}:{session_id}".encode()).hexdigest()[:12]
    return f"sess_{digest}"


class AuditEvent(BaseModel):
    """Single PDPL/GDPR-safe audit record (strictly zero plaintext PII)."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    client_id: str = Field(
        default="",
        description="Deterministic hashed tenant/client identifier derived from API key.",
    )
    session_id: str = Field(
        description="Redacted/hashed session reference (never exposes raw vault session_id).",
    )
    endpoint: str
    action: AuditAction
    risk_score: float = Field(ge=0.0, le=1.0)
    matched_categories: list[str] = Field(default_factory=list)
    dialect_hint: str = "unknown"
    pii_count: int = Field(default=0, ge=0)
    pii_entity_counts: dict[str, int] = Field(default_factory=dict)
    masked_preview: str = Field(
        default="",
        description="Truncated preview generated strictly from masked/anonymized text.",
    )
    latency_ms: float = Field(default=0.0, ge=0.0)


class AuditSummary(BaseModel):
    """Aggregated security telemetry for the RTL Audit Dashboard and monitoring API."""

    model_config = ConfigDict(frozen=True)

    total_requests: int = 0
    blocked_count: int = 0
    redacted_count: int = 0
    allowed_count: int = 0
    total_pii_protected: int = 0
    pii_by_entity: dict[str, int] = Field(default_factory=dict)
    avg_overhead_ms: float = 0.0
    p95_overhead_ms: float = 0.0


def build_masked_preview(masked_text: str, *, max_chars: int = 180) -> str:
    """Create a compact single-line preview strictly from already-anonymized text."""
    collapsed = " ".join(masked_text.split())
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 1] + "…"


class BaseAuditStore(ABC):
    """Abstract audit store persisting only redacted security metadata."""

    @abstractmethod
    def record(self, event: AuditEvent) -> None:
        """Persist a single audit event."""

    @abstractmethod
    def list_events(
        self,
        *,
        client_id: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[AuditEvent]:
        """Return most-recent audit events, optionally scoped by client_id and action."""

    @abstractmethod
    def summary(self, *, client_id: str | None = None) -> AuditSummary:
        """Return aggregated KPI counters across recorded events (optionally scoped by client)."""


class InMemoryAuditStore(BaseAuditStore):
    """Thread-safe bounded in-memory audit log store."""

    def __init__(self, *, max_events: int = 2000) -> None:
        self._lock = threading.RLock()
        self._events: deque[AuditEvent] = deque(maxlen=max_events)

    def record(self, event: AuditEvent) -> None:
        with self._lock:
            self._events.appendleft(event)

    def list_events(
        self,
        *,
        client_id: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[AuditEvent]:
        normalized_action = action.upper() if action else None
        capped = max(1, min(limit, 500))
        with self._lock:
            items = list(self._events)
        if client_id is not None:
            items = [e for e in items if e.client_id == client_id]
        if normalized_action not in {None, "", "ALL"}:
            items = [e for e in items if e.action == normalized_action]
        return items[:capped]

    def summary(self, *, client_id: str | None = None) -> AuditSummary:
        with self._lock:
            events = list(self._events)
        if client_id is not None:
            events = [e for e in events if e.client_id == client_id]
        return _summarize_events(events)


class SQLiteAuditStore(BaseAuditStore):
    """Thread-safe SQLite audit log store persisting strictly zero plaintext PII."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        if str(self._db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    client_id TEXT NOT NULL DEFAULT '',
                    session_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    matched_categories TEXT NOT NULL,
                    dialect_hint TEXT NOT NULL,
                    pii_count INTEGER NOT NULL,
                    pii_entity_counts TEXT NOT NULL,
                    masked_preview TEXT NOT NULL,
                    latency_ms REAL NOT NULL
                )
                """
            )
            # Non-breaking migration for existing SQLite files created before client_id existed
            columns = {
                row[1]
                for row in self._conn.execute("PRAGMA table_info(audit_events)").fetchall()
            }
            if "client_id" not in columns:
                self._conn.execute(
                    "ALTER TABLE audit_events ADD COLUMN client_id TEXT NOT NULL DEFAULT ''"
                )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_client ON audit_events(client_id)"
            )

    def record(self, event: AuditEvent) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, client_id, session_id, endpoint, action, risk_score,
                    matched_categories, dialect_hint, pii_count, pii_entity_counts,
                    masked_preview, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.client_id,
                    event.session_id,
                    event.endpoint,
                    event.action,
                    event.risk_score,
                    json.dumps(event.matched_categories, ensure_ascii=False),
                    event.dialect_hint,
                    event.pii_count,
                    json.dumps(event.pii_entity_counts, ensure_ascii=False),
                    event.masked_preview,
                    event.latency_ms,
                ),
            )

    @staticmethod
    def _row_to_event(row: tuple[object, ...]) -> AuditEvent:
        return AuditEvent(
            event_id=str(row[0]),
            timestamp=str(row[1]),
            client_id=str(row[2]),
            session_id=str(row[3]),
            endpoint=str(row[4]),
            action=str(row[5]),  # type: ignore[arg-type]
            risk_score=float(row[6]),
            matched_categories=json.loads(str(row[7])),
            dialect_hint=str(row[8]),
            pii_count=int(row[9]),
            pii_entity_counts=json.loads(str(row[10])),
            masked_preview=str(row[11]),
            latency_ms=float(row[12]),
        )

    def list_events(
        self,
        *,
        client_id: str | None = None,
        action: str | None = None,
        limit: int = 50,
    ) -> list[AuditEvent]:
        normalized_action = action.upper() if action else None
        capped = max(1, min(limit, 500))
        clauses: list[str] = []
        params: list[object] = []

        if client_id is not None:
            clauses.append("client_id = ?")
            params.append(client_id)
        if normalized_action not in {None, "", "ALL"}:
            clauses.append("action = ?")
            params.append(normalized_action)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(capped)
        with self._lock:
            cursor = self._conn.execute(
                f"""
                SELECT event_id, timestamp, client_id, session_id, endpoint, action, risk_score,
                       matched_categories, dialect_hint, pii_count, pii_entity_counts,
                       masked_preview, latency_ms
                FROM audit_events
                {where_sql}
                ORDER BY seq DESC
                LIMIT ?
                """,
                tuple(params),
            )
            rows = cursor.fetchall()
        return [self._row_to_event(row) for row in rows]

    def summary(self, *, client_id: str | None = None) -> AuditSummary:
        with self._lock:
            if client_id is not None:
                cursor = self._conn.execute(
                    """
                    SELECT event_id, timestamp, client_id, session_id, endpoint, action, risk_score,
                           matched_categories, dialect_hint, pii_count, pii_entity_counts,
                           masked_preview, latency_ms
                    FROM audit_events
                    WHERE client_id = ?
                    ORDER BY seq DESC
                    LIMIT 5000
                    """,
                    (client_id,),
                )
            else:
                cursor = self._conn.execute(
                    """
                    SELECT event_id, timestamp, client_id, session_id, endpoint, action, risk_score,
                           matched_categories, dialect_hint, pii_count, pii_entity_counts,
                           masked_preview, latency_ms
                    FROM audit_events
                    ORDER BY seq DESC
                    LIMIT 5000
                    """
                )
            rows = cursor.fetchall()
        events = [self._row_to_event(row) for row in rows]
        return _summarize_events(events)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _summarize_events(events: list[AuditEvent]) -> AuditSummary:
    if not events:
        return AuditSummary()

    blocked = 0
    redacted = 0
    allowed = 0
    total_pii = 0
    pii_counter: Counter[str] = Counter()
    latencies: list[float] = []

    for ev in events:
        if ev.action == "BLOCK":
            blocked += 1
        elif ev.action == "REDACTED":
            redacted += 1
        else:
            allowed += 1
        total_pii += ev.pii_count
        pii_counter.update(ev.pii_entity_counts)
        latencies.append(ev.latency_ms)

    latencies.sort()
    avg_ms = sum(latencies) / len(latencies)
    p95_idx = min(len(latencies) - 1, int(len(latencies) * 0.95))
    p95_ms = latencies[p95_idx]

    return AuditSummary(
        total_requests=len(events),
        blocked_count=blocked,
        redacted_count=redacted,
        allowed_count=allowed,
        total_pii_protected=total_pii,
        pii_by_entity=dict(pii_counter.most_common()),
        avg_overhead_ms=round(avg_ms, 3),
        p95_overhead_ms=round(p95_ms, 3),
    )
