"use client";

import React, { useMemo, useState } from "react";
import { Lock, Search, ShieldAlert, ShieldCheck } from "lucide-react";

import { TokenText } from "@/components/TokenText";
import { ACTION_META, COPY, DIALECT_LABELS } from "@/lib/i18n";
import type { AuditEvent, Locale } from "@/types/manee";

interface AuditLogViewProps {
  locale: Locale;
  events: AuditEvent[];
  activeFilter: string;
  onFilterChange: (action: string) => void;
  loading: boolean;
}

const FILTER_OPTIONS = ["ALL", "BLOCK", "REDACTED", "ALLOW"] as const;

export function AuditLogView({
  locale,
  events,
  activeFilter,
  onFilterChange,
  loading,
}: AuditLogViewProps) {
  const t = COPY[locale];
  const [query, setQuery] = useState("");

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return events;
    return events.filter((ev) => {
      const haystack = [
        ev.masked_preview,
        ev.session_id,
        ev.dialect_hint,
        ev.action,
        ...ev.matched_categories,
        ...Object.keys(ev.pii_entity_counts),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [events, query]);

  return (
    <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-4">
      {/* Toolbar: Filter Pills + Search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="flex flex-wrap items-center gap-2"
          role="group"
          aria-label={t.colAction}
        >
          {FILTER_OPTIONS.map((opt) => {
            const isSelected = activeFilter === opt;
            const label =
              opt === "ALL"
                ? t.filterAll
                : `${ACTION_META[opt][locale]} (${opt})`;
            return (
              <button
                key={opt}
                type="button"
                onClick={() => onFilterChange(opt)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  isSelected
                    ? "bg-emerald-50 border-emerald-200 text-emerald-800"
                    : "bg-white border-slate-200 text-slate-600 hover:text-slate-900 hover:bg-slate-50"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.searchPlaceholder}
            aria-label={t.searchPlaceholder}
            className="w-full rounded-lg bg-slate-50 border border-slate-300 ps-9 pe-3 py-1.5 text-xs sm:text-sm text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-emerald-600 focus:outline-none"
          />
        </div>
      </div>

      {/* Zero-Plaintext-PII Guarantee Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-emerald-50 border border-emerald-200 px-3.5 py-2.5 text-xs text-emerald-800">
        <span className="inline-flex items-center gap-2 font-medium">
          <Lock className="w-3.5 h-3.5 text-emerald-600" />
          {locale === "ar"
            ? "سجل تدقيق معزول لكل عميل: المعاينة مقنّعة بالكامل ومعرّفات الجلسات مشفّرة بالتجزئة (SHA-256)."
            : "Tenant-isolated audit log: previews are masked and session IDs are SHA-256 redacted prior to storage."}
        </span>
        <span className="font-mono font-semibold text-emerald-700" dir="ltr">
          {filteredEvents.length} events
        </span>
      </div>

      {/* Table */}
      <div className="overflow-x-auto rounded-xl border border-slate-200">
        <table className="w-full text-xs sm:text-sm border-collapse">
          <thead>
            <tr className="bg-slate-50 text-slate-600 border-b border-slate-200">
              <th className="py-3 px-3.5 text-start font-semibold whitespace-nowrap">
                {t.colTime}
              </th>
              <th className="py-3 px-3.5 text-start font-semibold whitespace-nowrap">
                {t.colAction}
              </th>
              <th className="py-3 px-3.5 text-start font-semibold whitespace-nowrap">
                {t.colRisk}
              </th>
              <th className="py-3 px-3.5 text-start font-semibold whitespace-nowrap">
                {t.colPii}
              </th>
              <th className="py-3 px-3.5 text-start font-semibold">
                {t.colPreview}
              </th>
              <th className="py-3 px-3.5 text-start font-semibold whitespace-nowrap">
                {t.colLatency}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 bg-white">
            {loading && filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-500">
                  {locale === "ar" ? "جارٍ تحميل سجل التدقيق..." : "Loading audit events..."}
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-500">
                  {t.auditEmpty}
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev) => {
                const actionMeta = ACTION_META[ev.action];
                const riskPct = Math.round(ev.risk_score * 100);
                const timestamp = ev.timestamp.replace("T", " ").slice(0, 19);
                const dialect =
                  DIALECT_LABELS[ev.dialect_hint]?.[locale] ?? ev.dialect_hint;

                return (
                  <tr
                    key={ev.event_id}
                    className="hover:bg-slate-50 transition-colors align-top"
                  >
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <div className="font-mono text-xs text-slate-700" dir="ltr">
                        {timestamp}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {dialect}
                      </div>
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-xs font-semibold ${actionMeta.badgeClass}`}
                      >
                        {ev.action === "BLOCK" ? (
                          <ShieldAlert className="w-3 h-3" />
                        ) : (
                          <ShieldCheck className="w-3 h-3" />
                        )}
                        {actionMeta[locale]}
                      </span>
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <span
                        dir="ltr"
                        className={`font-mono text-xs font-bold ${
                          riskPct >= 60
                            ? "text-rose-600"
                            : riskPct >= 30
                            ? "text-amber-600"
                            : "text-emerald-600"
                        }`}
                      >
                        {riskPct}%
                      </span>
                    </td>
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded-md bg-amber-50 border border-amber-200 text-amber-800">
                        {ev.pii_count}
                      </span>
                    </td>
                    <td className="py-3 px-3.5 min-w-[260px]">
                      <div className="flex items-start gap-2">
                        <span
                          title={t.zeroPiiBadge}
                          className="shrink-0 mt-1 inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200"
                        >
                          <Lock className="w-2.5 h-2.5" />
                          {t.zeroPiiBadge}
                        </span>
                        <div className="text-xs text-slate-800 leading-6">
                          <TokenText text={ev.masked_preview || "—"} />
                        </div>
                      </div>
                    </td>
                    <td
                      className="py-3 px-3.5 whitespace-nowrap font-mono text-xs text-slate-700"
                      dir="ltr"
                    >
                      {ev.latency_ms.toFixed(2)} ms
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
