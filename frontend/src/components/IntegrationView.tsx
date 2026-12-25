"use client";

import React, { useState } from "react";
import { Check, Code2, Copy, Terminal } from "lucide-react";

import { MANEE_API_URL } from "@/lib/api";
import { COPY } from "@/lib/i18n";
import type { Locale } from "@/types/manee";

interface IntegrationViewProps {
  locale: Locale;
}

type IntegrationTab = "sdk" | "openai" | "curl";

export function IntegrationView({ locale }: IntegrationViewProps) {
  const t = COPY[locale];
  const [tab, setTab] = useState<IntegrationTab>("sdk");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const snippets: Record<
    IntegrationTab,
    {
      title: Record<Locale, string>;
      desc: Record<Locale, string>;
      filename: string;
      code: string;
    }
  > = {
    sdk: {
      title: {
        ar: "مكتبة Python SDK (٣ أسطر فقط)",
        en: "Python SDK (3 Lines)",
      },
      desc: {
        ar: "تقنيع البيانات الحساسة (رقم قومي، إقامة، هوية إماراتية، IBAN، أسماء مركبة) وتشفيرها في الخزينة ثم استعادتها بدقة.",
        en: "Anonymize MENA PII with mathematical checksums into the encrypted Fernet vault and restore seamlessly.",
      },
      filename: "quickstart.py",
      code: `from manee import ManeeVault

vault = ManeeVault()
masked = vault.anonymize("اسمي أحمد عبد الرحمن، رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥", session_id="s1")
restored = vault.deanonymize(masked.anonymized_text, session_id="s1")`,
    },
    openai: {
      title: {
        ar: "عميل OpenAI عبر بوابة مَنيع (Drop-in Proxy)",
        en: "OpenAI Python Client via Manee Proxy",
      },
      desc: {
        ar: "وجّه أي تطبيق يستخدم OpenAI SDK نحو خادم مَنيع لحماية الطلبات والبث المباشر SSE تلقائياً دون تعديل منطق التطبيق.",
        en: "Point any OpenAI SDK client to Manee Proxy for automatic prompt-injection blocking and streaming SSE re-hydration.",
      },
      filename: "openai_proxy_client.py",
      code: `from openai import OpenAI

client = OpenAI(
    base_url="${MANEE_API_URL}/v1",
    api_key="<YOUR_MANEE_API_KEY>",  # Authenticates to Manee (never forwarded upstream)
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[
        {"role": "user", "content": "اسمي أحمد علي، رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥، كيف أحدث حسابي؟"}
    ],
    extra_headers={"X-Manee-Session-Id": "customer-session-42"},
)
print(resp.choices[0].message.content)`,
    },
    curl: {
      title: {
        ar: "اختبار سريع عبر curl",
        en: "Quick curl Verification",
      },
      desc: {
        ar: "افحص أي نص عربي أو فرانكو مباشرة عبر نقطة الفحص المستقلة وشاهد الترويسات الأمنية X-Manee-*.",
        en: "Inspect Arabic or Arabizi prompts directly against the standalone guard scan endpoint with X-Manee-* headers.",
      },
      filename: "scan.sh",
      code: `curl -i -X POST "${MANEE_API_URL}/v1/guard/scan" \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: <YOUR_MANEE_API_KEY>" \\
  -d '{
    "text": "اسمي أحمد عبد الرحمن، رقمي القومي ٢٩٩٠١٠١٠١١٢٣٤٥ والآيبان EG380019000500000000263180002",
    "include_rehydration_preview": true
  }'`,
    },
  };

  const active = snippets[tab];

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(active.code);
      setCopiedKey(tab);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  }

  return (
    <div className="space-y-5">
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
          <div className="flex flex-wrap gap-2" role="tablist">
            {(["sdk", "openai", "curl"] as const).map((key) => {
              const isSelected = tab === key;
              return (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => setTab(key)}
                  className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs sm:text-sm font-semibold border transition-colors ${
                    isSelected
                      ? "bg-emerald-50 border-emerald-200 text-emerald-800"
                      : "bg-white border-slate-200 text-slate-600 hover:text-slate-900 hover:bg-slate-50"
                  }`}
                >
                  {key === "curl" ? (
                    <Terminal className="w-4 h-4" />
                  ) : (
                    <Code2 className="w-4 h-4" />
                  )}
                  {snippets[key].title[locale]}
                </button>
              );
            })}
          </div>
        </div>

        <p className="text-xs sm:text-sm text-slate-600 mb-4 leading-relaxed">
          {active.desc[locale]}
        </p>

        <div className="rounded-xl overflow-hidden border border-slate-200 bg-slate-50">
          <div
            dir="ltr"
            className="flex items-center justify-between px-4 py-2.5 bg-slate-100 border-b border-slate-200"
          >
            <span className="font-mono text-xs font-medium text-slate-600">
              {active.filename}
            </span>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-xs font-medium text-slate-700 transition-colors"
            >
              {copiedKey === tab ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" />
                  <span className="text-emerald-700">{t.copied}</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5 text-slate-500" />
                  <span>{t.copy}</span>
                </>
              )}
            </button>
          </div>

          <pre
            dir="ltr"
            className="p-4 overflow-x-auto font-mono text-xs sm:text-sm text-slate-800 leading-6"
          >
            <code>{active.code}</code>
          </pre>
        </div>
      </section>

      {/* Observability Headers Reference */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">
          {locale === "ar"
            ? "الترويسات الأمنية المُرجَعة في كل استجابة"
            : "Observability Headers Returned on Every Response"}
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3" dir="ltr">
          {[
            { name: "X-Manee-Action", desc: "ALLOW | REDACTED | BLOCK" },
            { name: "X-Manee-PII-Count", desc: "Protected MENA PII entities" },
            { name: "X-Manee-Risk-Score", desc: "Hybrid risk score (0.0–1.0)" },
            { name: "X-Manee-Overhead-Ms", desc: "Guardrail latency in ms" },
          ].map((hdr) => (
            <div
              key={hdr.name}
              className="rounded-xl bg-slate-50 border border-slate-200 p-3"
            >
              <div className="font-mono text-xs font-semibold text-cyan-800">
                {hdr.name}
              </div>
              <div className="text-xs text-slate-600 mt-1">{hdr.desc}</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
