"use client";

import React from "react";
import {
  Activity,
  CheckCircle2,
  Clock,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { COPY, ENTITY_META } from "@/lib/i18n";
import type { AuditSummary, Locale } from "@/types/manee";

interface OverviewViewProps {
  locale: Locale;
  summary: AuditSummary | null;
  loading: boolean;
}

const COMPLIANCE_FRAMEWORKS = [
  {
    id: "ksa-pdpl",
    title: { ar: "نظام حماية البيانات السعودي (KSA PDPL)", en: "KSA PDPL" },
    scope: {
      ar: "حماية الهوية الوطنية، الإقامة، والآيبان السعودي قبل العبور السحابي",
      en: "Masks Saudi National ID, Iqama & SA IBAN before cross-border LLM egress",
    },
    control: "Luhn + Mod-97 + Fernet TTL",
  },
  {
    id: "uae-pdpl",
    title: { ar: "قانون حماية البيانات الإماراتي (UAE PDPL)", en: "UAE PDPL (Law 45/2021)" },
    scope: {
      ar: "تحقق رياضي للهوية الإماراتية (784) وحسابات AE IBAN مع سجل تدقيق مقنّع",
      en: "Emirates ID (784) + AE IBAN validation with masked audit logs",
    },
    control: "784 Luhn + Masked Audit",
  },
  {
    id: "egypt-151",
    title: { ar: "قانون حماية البيانات المصري (151/2020)", en: "Egypt Law 151/2020" },
    scope: {
      ar: "كشف الرقم القومي بالأرقام الهندية والعربية والتحقق من كود المحافظة",
      en: "Eastern Arabic & ASCII 14-digit NID with CAPMAS governorate validation",
    },
    control: "CAPMAS + Arabic Offsets",
  },
  {
    id: "gdpr",
    title: { ar: "اللائحة الأوروبية لحماية البيانات (GDPR)", en: "EU GDPR" },
    scope: {
      ar: "تقليل البيانات وتشفيرها بالذاكرة مع انتهاء صلاحية تلقائي للجلسات",
      en: "Data minimization, Fernet encryption at rest, and deterministic TTL expiry",
    },
    control: "Art. 25 Privacy by Design",
  },
];

export function OverviewView({ locale, summary, loading }: OverviewViewProps) {
  const t = COPY[locale];

  const totalRequests = summary?.total_requests ?? 0;
  const blockedCount = summary?.blocked_count ?? 0;
  const protectedPii = summary?.total_pii_protected ?? 0;
  const avgLatency = summary?.avg_overhead_ms ?? 0;
  const p95Latency = summary?.p95_overhead_ms ?? 0;

  const piiEntries = Object.entries(summary?.pii_by_entity ?? {}).sort(
    (a, b) => b[1] - a[1]
  );
  const maxEntityCount = piiEntries.length > 0 ? piiEntries[0][1] : 1;

  return (
    <div className="space-y-6">
      {/* 4 Live KPI Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <article className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-3">
            <span>{t.kpiTotal}</span>
            <Activity className="w-4 h-4 text-teal-600" />
          </div>
          <div className="font-mono text-3xl font-bold text-slate-900 tabular-nums">
            {loading && !summary ? "…" : totalRequests}
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center gap-3">
            <span className="text-emerald-700 font-medium">
              {locale === "ar" ? "مسموح" : "Allow"}: {summary?.allowed_count ?? 0}
            </span>
            <span className="text-amber-700 font-medium">
              {locale === "ar" ? "مُقنَّع" : "Redacted"}: {summary?.redacted_count ?? 0}
            </span>
          </div>
        </article>

        <article className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-3">
            <span>{t.kpiBlocked}</span>
            <ShieldAlert className="w-4 h-4 text-rose-600" />
          </div>
          <div className="font-mono text-3xl font-bold text-rose-600 tabular-nums">
            {loading && !summary ? "…" : blockedCount}
          </div>
          <div className="mt-2 text-xs text-slate-500">
            {locale === "ar"
              ? "فصحى · مصري · خليجي · فرانكو"
              : "MSA · Egyptian · Gulf · Arabizi"}
          </div>
        </article>

        <article className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-3">
            <span>{t.kpiPii}</span>
            <Lock className="w-4 h-4 text-amber-600" />
          </div>
          <div className="font-mono text-3xl font-bold text-amber-600 tabular-nums">
            {loading && !summary ? "…" : protectedPii}
          </div>
          <div className="mt-2 text-xs text-slate-500">
            {locale === "ar"
              ? "مشفّرة داخل خزينة Fernet"
              : "Encrypted inside Fernet vault"}
          </div>
        </article>

        <article className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-3">
            <span>{t.kpiLatency}</span>
            <Clock className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="font-mono text-3xl font-bold text-emerald-600 tabular-nums" dir="ltr">
            {loading && !summary ? "…" : `${avgLatency.toFixed(2)} ms`}
          </div>
          <div className="mt-2 text-xs text-slate-500 font-mono" dir="ltr">
            P95: {p95Latency.toFixed(2)} ms · Target &lt; 15 ms
          </div>
        </article>
      </section>

      {/* Protected PII Horizontal Bar Breakdown */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <div className="flex items-center justify-between gap-2 mb-5">
          <h2 className="text-sm font-semibold text-slate-900">
            {t.piiChartTitle}
          </h2>
          <span className="font-mono text-xs text-slate-500" dir="ltr">
            GET /v1/audit/summary
          </span>
        </div>

        {piiEntries.length === 0 ? (
          <div className="rounded-xl bg-slate-50 border border-slate-200 p-6 text-center text-xs sm:text-sm text-slate-500">
            {t.piiChartEmpty}
          </div>
        ) : (
          <div className="space-y-3.5">
            {piiEntries.map(([entityType, count]) => {
              const meta = ENTITY_META[entityType];
              const pct = Math.max(6, Math.round((count / maxEntityCount) * 100));
              return (
                <div key={entityType} className="space-y-1.5">
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-semibold text-slate-800">
                        {meta?.[locale] ?? entityType}
                      </span>
                      <span
                        dir="ltr"
                        className="font-mono text-[11px] font-medium text-cyan-800 bg-cyan-50 border border-cyan-200 px-1.5 py-0.5 rounded"
                      >
                        {entityType}
                      </span>
                    </div>
                    <span className="font-mono font-bold text-slate-900 tabular-nums">
                      {count}
                    </span>
                  </div>
                  <div className="h-2.5 w-full rounded-full bg-slate-100 overflow-hidden border border-slate-200">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-teal-600 to-emerald-500 transition-all duration-500"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Compliance Readiness Strip */}
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <div className="flex items-center gap-2 mb-4">
          <ShieldCheck className="w-4 h-4 text-emerald-600" />
          <h2 className="text-sm font-semibold text-slate-900">
            {t.complianceTitle}
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
          {COMPLIANCE_FRAMEWORKS.map((fw) => (
            <div
              key={fw.id}
              className="rounded-xl bg-slate-50 border border-slate-200 p-4 flex flex-col justify-between gap-3"
            >
              <div>
                <div className="flex items-start justify-between gap-2 mb-2">
                  <h3 className="text-xs sm:text-sm font-semibold text-slate-900 leading-snug">
                    {fw.title[locale]}
                  </h3>
                  <span className="shrink-0 inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-md px-1.5 py-0.5">
                    <CheckCircle2 className="w-3 h-3" />
                    {locale === "ar" ? "جاهز" : "Ready"}
                  </span>
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">
                  {fw.scope[locale]}
                </p>
              </div>
              <div
                dir="ltr"
                className="font-mono text-[11px] font-medium text-teal-800 pt-2 border-t border-slate-200"
              >
                {fw.control}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
