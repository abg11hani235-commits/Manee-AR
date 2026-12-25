"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  KeyRound,
  Languages,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { RiskGauge } from "@/components/RiskGauge";
import { TokenText } from "@/components/TokenText";
import { ManeeApiError, scanGuard } from "@/lib/api";
import {
  ACTION_META,
  CATEGORY_LABELS,
  COPY,
  DIALECT_LABELS,
  ENTITY_META,
  PLAYGROUND_PRESETS,
} from "@/lib/i18n";
import type { GuardScanResponse, Locale } from "@/types/manee";

interface PlaygroundViewProps {
  locale: Locale;
  onScanCompleted: () => void;
  onAuthRequired?: (status: number) => void;
}

export function PlaygroundView({
  locale,
  onScanCompleted,
  onAuthRequired,
}: PlaygroundViewProps) {
  const t = COPY[locale];
  const [inputText, setInputText] = useState<string>(PLAYGROUND_PRESETS[0].text);
  const [activePresetId, setActivePresetId] = useState<string | null>(
    PLAYGROUND_PRESETS[0].id
  );
  const [result, setResult] = useState<GuardScanResponse | null>(null);
  const [selectedToken, setSelectedToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runScan(textToScan: string) {
    const trimmed = textToScan.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setSelectedToken(null);
    try {
      const data = await scanGuard(trimmed);
      setResult(data);
      onScanCompleted();
    } catch (err) {
      if (err instanceof ManeeApiError && (err.status === 401 || err.status === 503)) {
        onAuthRequired?.(err.status);
      }
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setLoading(false);
    }
  }

  function handlePresetClick(presetId: string, presetText: string) {
    setActivePresetId(presetId);
    setInputText(presetText);
    void runScan(presetText);
  }

  const actionMeta = result ? ACTION_META[result.action] : null;
  const dialectLabel = result
    ? DIALECT_LABELS[result.dialect_hint]?.[locale] ?? result.dialect_hint
    : "—";

  return (
    <div className="space-y-6">
      {/* Input & One-Click Presets */}
      <section className="bg-surface border border-border rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <label
            htmlFor="firewall-prompt-input"
            className="text-sm font-semibold text-slate-100"
          >
            {t.inputLabel}
          </label>
          <span className="inline-flex items-center gap-1.5 text-xs text-cyan-300 bg-cyan-500/10 border border-cyan-500/25 rounded-md px-2.5 py-1 font-mono" dir="ltr">
            <Lock className="w-3.5 h-3.5" />
            POST /v1/guard/scan
          </span>
        </div>

        {/* 4 One-Click Presets */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 mb-4">
          {PLAYGROUND_PRESETS.map((preset) => {
            const isActive = activePresetId === preset.id;
            const toneBadge =
              preset.tone === "crimson"
                ? "text-red-300 bg-red-500/15 border-red-500/30"
                : preset.tone === "cyan"
                ? "text-cyan-300 bg-cyan-500/15 border-cyan-500/30"
                : "text-amber-300 bg-amber-500/15 border-amber-500/30";
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => handlePresetClick(preset.id, preset.text)}
                className={`group text-start p-3 rounded-lg border transition-colors flex items-center justify-between gap-3 ${
                  isActive
                    ? "bg-surface-hover border-cyan-500/50"
                    : "bg-surface-inset border-border hover:border-border-strong hover:bg-surface-hover/60"
                }`}
              >
                <span className="text-xs sm:text-sm font-medium text-slate-200 leading-snug">
                  {preset.label[locale]}
                </span>
                <span
                  className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded border ${toneBadge}`}
                >
                  {preset.tag[locale]}
                </span>
              </button>
            );
          })}
        </div>

        <textarea
          id="firewall-prompt-input"
          value={inputText}
          onChange={(e) => {
            setInputText(e.target.value);
            setActivePresetId(null);
          }}
          rows={4}
          placeholder={t.inputPlaceholder}
          className="w-full rounded-lg bg-surface-inset border border-border-strong px-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20 focus:outline-none leading-7 resize-y"
        />

        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-400">
            {result ? (
              <span className="inline-flex items-center gap-2 font-mono" dir="ltr">
                <span>session: {result.session_id}</span>
              </span>
            ) : (
              <span>{t.emptyStageHint}</span>
            )}
          </div>
          <button
            type="button"
            disabled={loading || !inputText.trim()}
            onClick={() => void runScan(inputText)}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-semibold transition-colors"
          >
            <Play className="w-4 h-4 fill-current" />
            {loading ? t.scanning : t.scanAction}
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs sm:text-sm text-red-200"
          >
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold">{t.offlineBannerTitle}</p>
              <p className="text-red-300/80 mt-0.5 font-mono text-xs" dir="ltr">
                {error}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Interactive 3-Stage Security Pipeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Stage 1: Threat & Dialect Analysis */}
        <section className="bg-surface border border-border rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-border">
            <div className="flex items-center gap-2">
              <span className="w-6 h-6 rounded-md bg-slate-800 border border-border-strong font-mono text-xs font-semibold flex items-center justify-center text-cyan-300">
                1
              </span>
              <h2 className="text-sm font-semibold text-slate-100">
                {t.stage1Title}
              </h2>
            </div>
            {result && (
              <span
                dir="ltr"
                className="inline-flex items-center gap-1 font-mono text-xs px-2 py-0.5 rounded bg-slate-800/90 text-emerald-300 border border-border"
              >
                <Clock className="w-3 h-3" />
                {result.latency_ms.toFixed(2)} ms
              </span>
            )}
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-slate-500 text-xs">
              <ShieldCheck className="w-8 h-8 mb-2 text-slate-600" />
              <p>{t.emptyStageHint}</p>
            </div>
          ) : (
            <div className="space-y-4 flex-1">
              <div className="flex items-center justify-between gap-4 bg-surface-inset border border-border rounded-lg p-4">
                <RiskGauge
                  score={result.risk_score}
                  label={t.riskGaugeLabel}
                />
                <div className="space-y-2.5 flex-1">
                  <div>
                    <div className="text-[11px] text-slate-400 mb-1">
                      {t.colAction}
                    </div>
                    {actionMeta && (
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-xs font-semibold ${actionMeta.badgeClass}`}
                      >
                        {result.action === "BLOCK" ? (
                          <ShieldAlert className="w-3.5 h-3.5" />
                        ) : (
                          <ShieldCheck className="w-3.5 h-3.5" />
                        )}
                        {actionMeta[locale]} ({result.action})
                      </span>
                    )}
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400 mb-1">
                      {t.dialectLabel}
                    </div>
                    <span className="inline-flex items-center gap-1.5 text-xs text-slate-200 bg-slate-800/80 border border-border px-2.5 py-1 rounded-md">
                      <Languages className="w-3.5 h-3.5 text-cyan-400" />
                      {dialectLabel}
                    </span>
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-400 mb-2">
                  {t.categoriesLabel}
                </div>
                {result.matched_categories.length === 0 ? (
                  <div className="flex items-center gap-2 text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg px-3 py-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>{t.noThreats}</span>
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {result.matched_categories.map((cat) => (
                      <span
                        key={cat}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-red-500/15 border border-red-500/35 text-red-200 text-xs font-medium"
                      >
                        <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                        {CATEGORY_LABELS[cat]?.[locale] ?? cat}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Stage 2: Encrypted Vault Output */}
        <section className="bg-surface border border-border rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-border">
            <div className="flex items-center gap-2">
              <span className="w-6 h-6 rounded-md bg-slate-800 border border-border-strong font-mono text-xs font-semibold flex items-center justify-center text-amber-300">
                2
              </span>
              <h2 className="text-sm font-semibold text-slate-100">
                {t.stage2Title}
              </h2>
            </div>
            {result && (
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                {result.pii_count} PII
              </span>
            )}
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-slate-500 text-xs">
              <KeyRound className="w-8 h-8 mb-2 text-slate-600" />
              <p>{t.emptyStageHint}</p>
            </div>
          ) : (
            <div className="space-y-4 flex-1 flex flex-col">
              <div className="rounded-lg bg-surface-inset border border-dashed border-border-strong p-3.5 text-sm text-slate-100 min-h-[104px]">
                <TokenText
                  text={result.masked_text}
                  selectedToken={selectedToken}
                  onSelectToken={(tok) =>
                    setSelectedToken((prev) => (prev === tok ? null : tok))
                  }
                />
              </div>

              <div className="flex-1">
                <div className="text-xs font-medium text-slate-400 mb-2">
                  {t.entitiesLabel}
                </div>
                {result.entities.length === 0 ? (
                  <p className="text-xs text-slate-400 bg-surface-inset border border-border rounded-lg px-3 py-2.5">
                    {t.noEntities}
                  </p>
                ) : (
                  <ul className="space-y-2 max-h-52 overflow-y-auto pe-1">
                    {result.entities.map((entity, idx) => {
                      const meta = ENTITY_META[entity.entity_type];
                      const isHighlighted = selectedToken === entity.token;
                      return (
                        <li key={`${entity.token}-${idx}`}>
                          <button
                            type="button"
                            onClick={() =>
                              setSelectedToken((prev) =>
                                prev === entity.token ? null : entity.token
                              )
                            }
                            className={`w-full text-start flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 transition-colors ${
                              isHighlighted
                                ? "bg-cyan-500/15 border-cyan-400/60"
                                : "bg-surface-inset border-border hover:border-border-strong"
                            }`}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                dir="ltr"
                                className="font-mono text-xs text-cyan-300 font-semibold"
                              >
                                {entity.token}
                              </span>
                              <span className="text-xs text-slate-200 truncate">
                                {meta?.[locale] ?? entity.entity_type}
                              </span>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <span
                                dir="ltr"
                                className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300 border border-border"
                              >
                                {meta?.validator ?? entity.detector}
                              </span>
                              <span
                                dir="ltr"
                                className="font-mono text-[11px] text-slate-400"
                              >
                                {Math.round(entity.confidence * 100)}%
                              </span>
                            </div>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Stage 3: Streaming Re-hydration Preview */}
        <section className="bg-surface border border-border rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-border">
            <div className="flex items-center gap-2">
              <span className="w-6 h-6 rounded-md bg-slate-800 border border-border-strong font-mono text-xs font-semibold flex items-center justify-center text-emerald-300">
                3
              </span>
              <h2 className="text-sm font-semibold text-slate-100">
                {t.stage3Title}
              </h2>
            </div>
            <Sparkles className="w-4 h-4 text-emerald-400" />
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-slate-500 text-xs">
              <Cpu className="w-8 h-8 mb-2 text-slate-600" />
              <p>{t.emptyStageHint}</p>
            </div>
          ) : !result.allowed ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center rounded-lg bg-red-500/10 border border-red-500/30 p-5">
              <ShieldAlert className="w-9 h-9 text-red-400 mb-2.5" />
              <p className="text-sm font-semibold text-red-200 mb-1">
                {ACTION_META.BLOCK[locale]} (HTTP 400)
              </p>
              <p className="text-xs text-red-200/80 leading-relaxed">
                {t.blockedStage3}
              </p>
            </div>
          ) : (
            <div className="space-y-4 flex-1 flex flex-col justify-between">
              <div>
                <div className="text-xs font-medium text-slate-400 mb-1.5 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-cyan-400" />
                  {t.cloudLlmLabel}
                </div>
                <div className="rounded-lg bg-surface-inset border border-border p-3 text-xs sm:text-sm text-slate-300 leading-relaxed">
                  <TokenText
                    text={result.simulated_llm_masked_reply ?? result.masked_text}
                    selectedToken={selectedToken}
                    onSelectToken={setSelectedToken}
                  />
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-emerald-300 mb-1.5 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  {t.userRestoredLabel}
                </div>
                <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs sm:text-sm text-emerald-100 leading-relaxed whitespace-pre-wrap break-words">
                  {result.rehydrated_preview ?? result.masked_text}
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
