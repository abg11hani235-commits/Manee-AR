import type {
  AuditEventsResponse,
  AuditSummary,
  GuardScanResponse,
  HealthResponse,
  LiveChatResult,
} from "@/types/manee";

export const MANEE_API_URL = (
  process.env.NEXT_PUBLIC_MANEE_API_URL || "http://localhost:8000"
).replace(/\/+$/, "");

const API_KEY_STORAGE_KEY = "manee_console_api_key";

export class ManeeApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ManeeApiError";
    this.status = status;
  }
}

export function getDefaultEnvApiKey(): string {
  return (process.env.NEXT_PUBLIC_MANEE_API_KEY || "").trim();
}

export function getStoredApiKey(): string {
  if (typeof window !== "undefined") {
    const saved = window.sessionStorage.getItem(API_KEY_STORAGE_KEY);
    if (saved && saved.trim()) {
      return saved.trim();
    }
  }
  return getDefaultEnvApiKey();
}

export function setStoredApiKey(key: string): void {
  if (typeof window === "undefined") return;
  const trimmed = key.trim();
  if (trimmed) {
    window.sessionStorage.setItem(API_KEY_STORAGE_KEY, trimmed);
  } else {
    window.sessionStorage.removeItem(API_KEY_STORAGE_KEY);
  }
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  options?: { requiresAuth?: boolean; apiKey?: string }
): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  const requiresAuth = options?.requiresAuth ?? true;
  const resolvedKey = (options?.apiKey ?? getStoredApiKey()).trim();

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (requiresAuth && resolvedKey) {
    headers["X-API-Key"] = resolvedKey;
  }

  try {
    const res = await fetch(`${MANEE_API_URL}${path}`, {
      ...init,
      signal: controller.signal,
      headers,
      cache: "no-store",
    });

    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      throw new ManeeApiError(
        res.status,
        `HTTP ${res.status}${detail ? `: ${detail.slice(0, 180)}` : ""}`
      );
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timeout);
  }
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", undefined, {
    requiresAuth: false,
  });
}

export function scanGuard(
  text: string,
  sessionId?: string,
  apiKey?: string
): Promise<GuardScanResponse> {
  return requestJson<GuardScanResponse>(
    "/v1/guard/scan",
    {
      method: "POST",
      body: JSON.stringify({
        text,
        session_id: sessionId || undefined,
        include_rehydration_preview: true,
      }),
    },
    { requiresAuth: true, apiKey }
  );
}

export function fetchAuditSummary(apiKey?: string): Promise<AuditSummary> {
  return requestJson<AuditSummary>("/v1/audit/summary", undefined, {
    requiresAuth: true,
    apiKey,
  });
}

export function fetchAuditEvents(
  action?: string,
  limit = 60,
  apiKey?: string
): Promise<AuditEventsResponse> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (action && action !== "ALL") {
    params.set("action", action);
  }
  return requestJson<AuditEventsResponse>(
    `/v1/audit/events?${params.toString()}`,
    undefined,
    { requiresAuth: true, apiKey }
  );
}

export async function sendLiveChatCompletion(
  prompt: string,
  options?: {
    model?: string | null;
    sessionId?: string;
    apiKey?: string;
  }
): Promise<LiveChatResult> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 30000);
  const resolvedKey = (options?.apiKey ?? getStoredApiKey()).trim();

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (resolvedKey) {
    headers["X-API-Key"] = resolvedKey;
  }
  if (options?.sessionId) {
    headers["X-Manee-Session-Id"] = options.sessionId;
  }

  const body: Record<string, unknown> = {
    messages: [
      {
        role: "system",
        content:
          "You are a concise, helpful MENA banking & customer-support assistant. Reply in the same language as the user in 2 short sentences. Preserve any placeholder tokens like <AR_NAME_1>, <EG_NATIONAL_ID_1>, <SA_IQAMA_1>, <AE_EMIRATES_ID_1>, <IBAN_1>, <AR_PHONE_1> verbatim with angle brackets intact.",
      },
      { role: "user", content: prompt },
    ],
  };
  if (options?.model) {
    body.model = options.model;
  }

  try {
    const res = await fetch(`${MANEE_API_URL}/v1/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal,
      cache: "no-store",
    });

    const actionHeader = (res.headers.get("X-Manee-Action") || "ALLOW") as
      | "ALLOW"
      | "BLOCK"
      | "REDACTED";
    const piiCount = Number(res.headers.get("X-Manee-PII-Count") || "0");
    const overheadMs = Number(res.headers.get("X-Manee-Overhead-Ms") || "0");
    const sessionId = res.headers.get("X-Manee-Session-Id") || options?.sessionId || "";

    if (res.status === 400) {
      const errData = (await res.json().catch(() => ({}))) as {
        error?: { message?: string; type?: string };
      };
      if (errData?.error?.type === "guardrail_violation") {
        return {
          blocked: true,
          action: "BLOCK",
          model: options?.model || "gemini",
          reply: errData.error.message || "Blocked by Manee guardrail.",
          pii_count: piiCount,
          overhead_ms: overheadMs,
          session_id: sessionId,
        };
      }
    }

    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      throw new ManeeApiError(
        res.status,
        `HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ""}`
      );
    }

    const data = (await res.json()) as {
      model?: string;
      choices?: Array<{ message?: { content?: string } }>;
    };
    const reply = data.choices?.[0]?.message?.content?.trim() || "";
    return {
      blocked: false,
      action: actionHeader,
      model: data.model || options?.model || "upstream",
      reply,
      pii_count: piiCount,
      overhead_ms: overheadMs,
      session_id: sessionId,
    };
  } finally {
    clearTimeout(timeout);
  }
}
