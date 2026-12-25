export type Locale = "ar" | "en";

export type NavTab = "playground" | "overview" | "audit" | "integration";

export type AuditAction = "ALLOW" | "BLOCK" | "REDACTED";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  vault_store: string;
  audit_store: string;
  upstream_configured: boolean;
  upstream_ready?: boolean;
  upstream_default_model?: string | null;
  auth_configured?: boolean;
}

export interface LiveChatResult {
  blocked: boolean;
  action: AuditAction;
  model: string;
  reply: string;
  pii_count: number;
  overhead_ms: number;
  session_id: string;
}

export interface GuardScanEntity {
  token: string;
  entity_type: string;
  start: number;
  end: number;
  confidence: number;
  detector: string;
  metadata: Record<string, string>;
}

export interface GuardScanResponse {
  session_id: string;
  allowed: boolean;
  action: AuditAction;
  risk_score: number;
  matched_categories: string[];
  dialect_hint: string;
  masked_text: string;
  pii_count: number;
  entities: GuardScanEntity[];
  latency_ms: number;
  simulated_llm_masked_reply?: string | null;
  rehydrated_preview?: string | null;
}

export interface AuditEvent {
  event_id: string;
  timestamp: string;
  session_id: string;
  endpoint: string;
  action: AuditAction;
  risk_score: number;
  matched_categories: string[];
  dialect_hint: string;
  pii_count: number;
  pii_entity_counts: Record<string, number>;
  masked_preview: string;
  latency_ms: number;
}

export interface AuditEventsResponse {
  count: number;
  events: AuditEvent[];
}

export interface AuditSummary {
  total_requests: number;
  blocked_count: number;
  redacted_count: number;
  allowed_count: number;
  total_pii_protected: number;
  pii_by_entity: Record<string, number>;
  avg_overhead_ms: number;
  p95_overhead_ms: number;
}
