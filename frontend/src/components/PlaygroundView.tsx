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
import { ManeeApiError, scanGuard, sendLiveChatCompletion } from "@/lib/api";
import {
  ACTION_META,
  CATEGORY_LABELS,
  COPY,
  DIALECT_LABELS,
  ENTITY_META,
  PLAYGROUND_PRESETS,
} from "@/lib/i18n";
import type { GuardScanResponse, LiveChatResult, Locale } from "@/types/manee";

interface PlaygroundViewProps {
  locale: Locale;
  upstreamReady?: boolean;
  defaultModel?: string | null;
  onScanCompleted: () => void;
  onAuthRequired?: (status: number) => void;
}

export function PlaygroundView({
  locale,
  upstreamReady = false,
  defaultModel = null,
  onScanCompleted,
  onAuthRequired,
}: PlaygroundViewProps) {
  const t = COPY[locale];
  const [inputText, setInputText] = useState<string>(PLAYGROUND_PRESETS[0].text);
  const [activePresetId, setActivePresetId] = useState<string | null>(
    PLAYGROUND_PRESETS[0].id
  );
  const [result, setResult] = useState<GuardScanResponse | null>(null);
  const [liveResult, setLiveResult] = useState<LiveChatResult | null>(null);
  const [selectedToken, setSelectedToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [liveLoading, setLiveLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runScan(textToScan: string) {
    const trimmed = textToScan.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setLiveResult(null);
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

  async function runLiveGemini(textToSend: string) {
    const trimmed = textToSend.trim();
    if (!trimmed) return;
    setLiveLoading(true);
    setError(null);
    try {
      const scanData = await scanGuard(trimmed);
      setResult(scanData);
      const chatData = await sendLiveChatCompletion(trimmed, {
        model: defaultModel,
        sessionId: scanData.session_id,
      });
      setLiveResult(chatData);
      onScanCompleted();
    } catch (err) {
      if (err instanceof ManeeApiError && (err.status === 401 || err.status === 503)) {
        onAuthRequired?.(err.status);
      }
      setError(err instanceof Error ? err.message : "Live LLM request failed");
    } finally {
      setLiveLoading(false);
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
      <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <label
            htmlFor="firewall-prompt-input"
            className="text-sm font-semibold text-slate-900"
          >
            {t.inputLabel}
          </label>
          <span
            className="inline-flex items-center gap-1.5 text-xs text-cyan-800 bg-cyan-50 border border-cyan-200 rounded-lg px-2.5 py-1 font-mono font-medium"
            dir="ltr"
          >
            <Lock className="w-3.5 h-3.5 text-cyan-600" />
            POST /v1/guard/scan
          </span>
        </div>

        {/* 4 One-Click Presets */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-4">
          {PLAYGROUND_PRESETS.map((preset) => {
            const isActive = activePresetId === preset.id;
            const toneBadge =
              preset.tone === "crimson"
                ? "text-rose-700 bg-rose-50 border-rose-200"
                : preset.tone === "cyan"
                ? "text-cyan-800 bg-cyan-50 border-cyan-200"
                : "text-amber-800 bg-amber-50 border-amber-200";
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => handlePresetClick(preset.id, preset.text)}
                className={`text-start p-3.5 rounded-xl border transition-all flex items-center justify-between gap-3 ${
                  isActive
                    ? "bg-emerald-50/70 border-emerald-500 ring-1 ring-emerald-500/20 text-slate-900"
                    : "bg-white border-slate-200 hover:border-slate-300 hover:bg-slate-50/60 text-slate-800"
                }`}
              >
                <span className="text-xs sm:text-sm font-medium leading-snug">
                  {preset.label[locale]}
                </span>
                <span
                  className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${toneBadge}`}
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
          className="w-full rounded-xl bg-slate-50 border border-slate-300 px-4 py-3 text-sm text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-emerald-600 focus:ring-2 focus:ring-emerald-500/20 focus:outline-none leading-7 resize-y"
        />

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-500">
            {result ? (
              <span className="inline-flex items-center gap-2 font-mono text-slate-600" dir="ltr">
                <span>session: {result.session_id}</span>
              </span>
            ) : (
              <span>{t.emptyStageHint}</span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            {upstreamReady && (
              <button
                type="button"
                disabled={loading || liveLoading || !inputText.trim()}
                onClick={() => void runLiveGemini(inputText)}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-white hover:bg-slate-50 border border-slate-300 disabled:opacity-50 disabled:cursor-not-allowed text-slate-800 text-sm font-semibold transition-colors shadow-sm"
              >
                <Sparkles className="w-4 h-4 text-teal-600" />
                {liveLoading ? t.sendingLiveChat : t.liveChatAction}
              </button>
            )}
            <button
              type="button"
              disabled={loading || liveLoading || !inputText.trim()}
              onClick={() => void runScan(inputText)}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-semibold transition-colors shadow-sm"
            >
              <Play className="w-4 h-4 fill-current" />
              {loading ? t.scanning : t.scanAction}
            </button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs sm:text-sm text-rose-800"
          >
            <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold">
                {error.startsWith("HTTP 401")
                  ? locale === "ar"
                    ? "مفتاح Manee API غير مطابق لإعدادات الخادم (401)"
                    : "Manee API key does not match server MANEE_API_KEYS (401)"
                  : t.offlineBannerTitle}
              </p>
              <p className="text-rose-700 mt-0.5 font-mono text-xs" dir="ltr">
                {error}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Interactive 3-Stage Security Pipeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Stage 1: Threat & Dialect Analysis */}
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-slate-200">
            <div className="flex items-center gap-2.5">
              <span className="w-6 h-6 rounded-lg bg-slate-100 border border-slate-200 font-mono text-xs font-bold flex items-center justify-center text-slate-700">
                1
              </span>
              <h2 className="text-sm font-semibold text-slate-900">
                {t.stage1Title}
              </h2>
            </div>
            {result && (
              <span
                dir="ltr"
                className="inline-flex items-center gap-1 font-mono text-xs font-semibold px-2 py-0.5 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200"
              >
                <Clock className="w-3 h-3" />
                {result.latency_ms.toFixed(2)} ms
              </span>
            )}
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-xs">
              <ShieldCheck className="w-8 h-8 mb-2 text-slate-300" />
              <p className="text-slate-500">{t.emptyStageHint}</p>
            </div>
          ) : (
            <div className="space-y-4 flex-1">
              <div className="flex items-center justify-between gap-4 bg-slate-50 border border-slate-200 rounded-xl p-4">
                <RiskGauge
                  score={result.risk_score}
                  label={t.riskGaugeLabel}
                />
                <div className="space-y-2.5 flex-1">
                  <div>
                    <div className="text-[11px] font-medium text-slate-500 mb-1">
                      {t.colAction}
                    </div>
                    {actionMeta && (
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-semibold ${actionMeta.badgeClass}`}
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
                    <div className="text-[11px] font-medium text-slate-500 mb-1">
                      {t.dialectLabel}
                    </div>
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 px-2.5 py-1 rounded-lg">
                      <Languages className="w-3.5 h-3.5 text-teal-600" />
                      {dialectLabel}
                    </span>
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-500 mb-2">
                  {t.categoriesLabel}
                </div>
                {result.matched_categories.length === 0 ? (
                  <div className="flex items-center gap-2 text-xs font-medium text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-xl px-3 py-2.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" />
                    <span>{t.noThreats}</span>
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {result.matched_categories.map((cat) => (
                      <span
                        key={cat}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs font-semibold"
                      >
                        <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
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
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-slate-200">
            <div className="flex items-center gap-2.5">
              <span className="w-6 h-6 rounded-lg bg-amber-50 border border-amber-200 font-mono text-xs font-bold flex items-center justify-center text-amber-800">
                2
              </span>
              <h2 className="text-sm font-semibold text-slate-900">
                {t.stage2Title}
              </h2>
            </div>
            {result && (
              <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded-md bg-amber-50 text-amber-800 border border-amber-200">
                {result.pii_count} PII
              </span>
            )}
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-xs">
              <KeyRound className="w-8 h-8 mb-2 text-slate-300" />
              <p className="text-slate-500">{t.emptyStageHint}</p>
            </div>
          ) : (
            <div className="space-y-4 flex-1 flex flex-col">
              <div className="rounded-xl bg-slate-50 border border-dashed border-slate-300 p-3.5 text-sm text-slate-800 min-h-[104px]">
                <TokenText
                  text={result.masked_text}
                  selectedToken={selectedToken}
                  onSelectToken={(tok) =>
                    setSelectedToken((prev) => (prev === tok ? null : tok))
                  }
                />
              </div>

              <div className="flex-1">
                <div className="text-xs font-medium text-slate-500 mb-2">
                  {t.entitiesLabel}
                </div>
                {result.entities.length === 0 ? (
                  <p className="text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-xl px-3 py-2.5">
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
                            className={`w-full text-start flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2 transition-colors ${
                              isHighlighted
                                ? "bg-cyan-50 border-cyan-400"
                                : "bg-slate-50 border-slate-200 hover:border-slate-300 hover:bg-slate-100/70"
                            }`}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                dir="ltr"
                                className="font-mono text-xs text-cyan-800 font-semibold"
                              >
                                {entity.token}
                              </span>
                              <span className="text-xs font-medium text-slate-700 truncate">
                                {meta?.[locale] ?? entity.entity_type}
                              </span>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <span
                                dir="ltr"
                                className="font-mono text-[11px] font-medium px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200"
                              >
                                {meta?.validator ?? entity.detector}
                              </span>
                              <span
                                dir="ltr"
                                className="font-mono text-[11px] text-slate-500"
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
        <section className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm flex flex-col">
          <div className="flex items-center justify-between gap-2 pb-3.5 mb-4 border-b border-slate-200">
            <div className="flex items-center gap-2.5">
              <span className="w-6 h-6 rounded-lg bg-emerald-50 border border-emerald-200 font-mono text-xs font-bold flex items-center justify-center text-emerald-700">
                3
              </span>
              <h2 className="text-sm font-semibold text-slate-900">
                {t.stage3Title}
              </h2>
            </div>
            <Sparkles className="w-4 h-4 text-emerald-600" />
          </div>

          {!result ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-8 text-xs">
              <Cpu className="w-8 h-8 mb-2 text-slate-300" />
              <p className="text-slate-500">{t.emptyStageHint}</p>
            </div>
          ) : !result.allowed ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center rounded-xl bg-rose-50 border border-rose-200 p-5">
              <ShieldAlert className="w-9 h-9 text-rose-600 mb-2.5" />
              <p className="text-sm font-semibold text-rose-800 mb-1">
                {ACTION_META.BLOCK[locale]} (HTTP 400)
              </p>
              <p className="text-xs text-rose-700 leading-relaxed">
                {t.blockedStage3}
              </p>
            </div>
          ) : (
            <div className="space-y-4 flex-1 flex flex-col justify-between">
              <div>
                <div className="text-xs font-medium text-slate-600 mb-1.5 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-cyan-600" />
                  {t.cloudLlmLabel}
                </div>
                <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 text-xs sm:text-sm text-slate-700 leading-relaxed">
                  <TokenText
                    text={result.simulated_llm_masked_reply ?? result.masked_text}
                    selectedToken={selectedToken}
                    onSelectToken={setSelectedToken}
                  />
                </div>
              </div>

              <div>
                <div className="text-xs font-semibold text-emerald-700 mb-1.5 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    {liveResult && !liveResult.blocked
                      ? t.liveReplyLabel
                      : t.userRestoredLabel}
                  </span>
                  {liveResult && !liveResult.blocked && (
                    <span
                      dir="ltr"
                      className="font-mono text-[10px] font-semibold px-2 py-0.5 rounded bg-white text-teal-700 border border-teal-200"
                    >
                      {liveResult.model}
                    </span>
                  )}
                </div>
                <div className="rounded-xl bg-emerald-50 border border-emerald-200 p-3 text-xs sm:text-sm text-emerald-950 leading-relaxed whitespace-pre-wrap break-words">
                  {liveResult && !liveResult.blocked
                    ? liveResult.reply
                    : result.rehydrated_preview ?? result.masked_text}
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
