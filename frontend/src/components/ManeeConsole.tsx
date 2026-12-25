"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Code2,
  FileSearch,
  Globe,
  KeyRound,
  Menu,
  RefreshCw,
  Shield,
  Sparkles,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";

import { AuditLogView } from "@/components/AuditLogView";
import { IntegrationView } from "@/components/IntegrationView";
import { OverviewView } from "@/components/OverviewView";
import { PlaygroundView } from "@/components/PlaygroundView";
import {
  fetchAuditEvents,
  fetchAuditSummary,
  fetchHealth,
  getStoredApiKey,
  MANEE_API_URL,
  ManeeApiError,
  setStoredApiKey,
} from "@/lib/api";
import { COPY, NAV_ITEMS } from "@/lib/i18n";
import type {
  AuditEvent,
  AuditSummary,
  HealthResponse,
  Locale,
  NavTab,
} from "@/types/manee";

const NAV_ICONS: Record<NavTab, React.ComponentType<{ className?: string }>> = {
  playground: Sparkles,
  overview: Activity,
  audit: FileSearch,
  integration: Code2,
};

export function ManeeConsole() {
  const [locale, setLocale] = useState<Locale>("ar");
  const [activeTab, setActiveTab] = useState<NavTab>("playground");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [isOnline, setIsOnline] = useState<boolean>(false);
  const [apiKey, setApiKey] = useState<string>("");
  const [apiKeyDraft, setApiKeyDraft] = useState<string>("");
  const [authStatus, setAuthStatus] = useState<"ok" | "missing" | "unconfigured">("ok");
  const [showKeyModal, setShowKeyModal] = useState<boolean>(false);
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [auditFilter, setAuditFilter] = useState<string>("ALL");
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const t = COPY[locale];
  const currentNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  useEffect(() => {
    const initialKey = getStoredApiKey();
    setApiKey(initialKey);
    setApiKeyDraft(initialKey);
  }, []);

  // Sync HTML dir & lang attributes whenever AR / EN changes
  useEffect(() => {
    document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
    document.documentElement.lang = locale;
  }, [locale]);

  const loadTelemetry = useCallback(
    async (filterAction: string, overrideKey?: string) => {
      setRefreshing(true);
      const effectiveKey = overrideKey !== undefined ? overrideKey : getStoredApiKey();
      try {
        const h = await fetchHealth();
        setHealth(h);
        setIsOnline(h.status === "ok");

        try {
          const [s, ev] = await Promise.all([
            fetchAuditSummary(effectiveKey),
            fetchAuditEvents(filterAction, 80, effectiveKey),
          ]);
          setSummary(s);
          setEvents(ev.events);
          setAuthStatus("ok");
        } catch (err) {
          if (err instanceof ManeeApiError && err.status === 503) {
            setAuthStatus("unconfigured");
          } else if (err instanceof ManeeApiError && err.status === 401) {
            setAuthStatus("missing");
          }
        }
      } catch {
        setIsOnline(false);
      } finally {
        setRefreshing(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadTelemetry(auditFilter);
  }, [auditFilter, loadTelemetry]);

  function handleSaveApiKey(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = apiKeyDraft.trim();
    setStoredApiKey(trimmed);
    setApiKey(trimmed);
    setShowKeyModal(false);
    void loadTelemetry(auditFilter, trimmed);
  }

  // Lightweight background health heartbeat every 20s
  useEffect(() => {
    const id = setInterval(() => {
      void fetchHealth()
        .then((h) => {
          setHealth(h);
          setIsOnline(h.status === "ok");
        })
        .catch(() => setIsOnline(false));
    }, 20000);
    return () => clearInterval(id);
  }, []);

  function toggleLocale() {
    setLocale((prev) => (prev === "ar" ? "en" : "ar"));
  }

  function selectTab(nextTab: NavTab) {
    setActiveTab(nextTab);
    setMobileNavOpen(false);
  }

  return (
    <div className="min-h-screen flex bg-obsidian text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Navigation */}
      <aside
        className={`fixed lg:sticky top-0 z-40 h-screen w-64 shrink-0 bg-surface border-e border-border flex flex-col transition-transform duration-200 ${
          mobileNavOpen
            ? "translate-x-0"
            : locale === "ar"
            ? "translate-x-full lg:translate-x-0"
            : "-translate-x-full lg:translate-x-0"
        }`}
      >
        {/* Brand Block */}
        <div className="h-16 px-5 border-b border-border flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-baseline gap-1.5">
                <span className="text-base font-bold text-slate-50 truncate">
                  {t.brandName}
                </span>
                <span className="font-mono text-[11px] text-cyan-400">
                  {t.brandEn}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 truncate">
                {t.brandTagline}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-slate-200 hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 p-3 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = NAV_ICONS[item.id];
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => selectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors text-start ${
                  isActive
                    ? "bg-cyan-500/15 text-cyan-200 border border-cyan-500/35"
                    : "text-slate-400 hover:text-slate-100 hover:bg-surface-hover border border-transparent"
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    isActive ? "text-cyan-400" : "text-slate-500"
                  }`}
                />
                <span className="truncate">{item.label[locale]}</span>
              </button>
            );
          })}
        </nav>

        {/* Backend Endpoint Info Footer */}
        <div className="p-4 border-t border-border space-y-2">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>{locale === "ar" ? "خادم البوابة" : "Gateway"}</span>
            <span className="font-mono text-slate-300" dir="ltr">
              {health ? `v${health.version}` : "v0.2.0"}
            </span>
          </div>
          <div
            dir="ltr"
            className="font-mono text-[11px] text-slate-400 bg-surface-inset border border-border rounded-md px-2.5 py-1.5 truncate"
            title={MANEE_API_URL}
          >
            {MANEE_API_URL}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Sticky Top Bar */}
        <header className="sticky top-0 z-20 h-16 bg-obsidian/90 backdrop-blur-md border-b border-border px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-lg bg-surface border border-border text-slate-300 hover:text-white"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-sm sm:text-base font-bold text-slate-50 truncate">
                {currentNav.label[locale]}
              </h1>
              <p className="hidden sm:block text-xs text-slate-400 truncate">
                {currentNav.subtitle[locale]}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            {/* Live Connection Status */}
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-xs font-semibold border ${
                isOnline
                  ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-300"
                  : "bg-red-500/10 border-red-500/35 text-red-300"
              }`}
            >
              {isOnline ? (
                <Wifi className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <WifiOff className="w-3.5 h-3.5 text-red-400" />
              )}
              <span className="hidden sm:inline">
                {isOnline ? t.connected : t.offline}
              </span>
            </span>

            {/* API Key Button */}
            <button
              type="button"
              onClick={() => setShowKeyModal((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface border text-xs font-medium transition-colors ${
                authStatus === "missing"
                  ? "border-amber-500/60 text-amber-300"
                  : apiKey
                  ? "border-emerald-500/40 text-emerald-300"
                  : "border-border text-slate-300 hover:border-border-strong"
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span className="hidden md:inline">
                {locale === "ar" ? "مفتاح API" : "API Key"}
              </span>
            </button>

            {/* Refresh */}
            <button
              type="button"
              onClick={() => void loadTelemetry(auditFilter)}
              disabled={refreshing}
              aria-label={t.refresh}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface border border-border hover:border-border-strong text-xs font-medium text-slate-200 transition-colors"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-cyan-400" : "text-slate-400"}`}
              />
              <span className="hidden md:inline">{t.refresh}</span>
            </button>

            {/* AR / EN Direction Switcher */}
            <button
              type="button"
              onClick={toggleLocale}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface border border-border-strong hover:border-cyan-500/50 text-xs font-semibold text-slate-100 transition-colors"
            >
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              <span className="font-mono" dir="ltr">
                {locale === "ar" ? "EN" : "AR"}
              </span>
            </button>
          </div>
        </header>

        {/* Active View Canvas */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1400px] w-full mx-auto">
          {!isOnline && (
            <div
              role="status"
              className="mb-5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs sm:text-sm text-amber-200 flex flex-wrap items-center justify-between gap-2"
            >
              <div>
                <span className="font-semibold">{t.offlineBannerTitle} — </span>
                <span className="text-amber-200/85">{t.offlineBannerBody}</span>
              </div>
              <code
                dir="ltr"
                className="font-mono text-xs bg-obsidian/70 px-2.5 py-1 rounded border border-amber-500/30 text-amber-100"
              >
                uvicorn manee.proxy.app:app --port 8000
              </code>
            </div>
          )}

          {isOnline && (authStatus === "missing" || showKeyModal) && (
            <form
              onSubmit={handleSaveApiKey}
              className="mb-5 rounded-xl border border-cyan-500/35 bg-surface px-4 py-3.5 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="text-xs sm:text-sm text-slate-200">
                <span className="font-semibold text-cyan-300">
                  {locale === "ar"
                    ? "مطلوب مفتاح Manee API (X-API-Key): "
                    : "Manee API Key Required (X-API-Key): "}
                </span>
                <span className="text-slate-400">
                  {locale === "ar"
                    ? "أدخل مفتاحاً من MANEE_API_KEYS لتفعيل الفحص وسجل التدقيق المعزول لكل عميل."
                    : "Enter a key from MANEE_API_KEYS to authorize scans and tenant-isolated audit telemetry."}
                </span>
              </div>
              <div className="flex items-center gap-2 w-full sm:w-auto">
                <input
                  type="password"
                  dir="ltr"
                  value={apiKeyDraft}
                  onChange={(e) => setApiKeyDraft(e.target.value)}
                  placeholder="manee_live_..."
                  aria-label="Manee API Key"
                  className="flex-1 sm:w-64 rounded-lg bg-surface-inset border border-border-strong px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="submit"
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition-colors"
                >
                  {locale === "ar" ? "حفظ وتفعيل" : "Apply Key"}
                </button>
              </div>
            </form>
          )}

          {isOnline && authStatus === "unconfigured" && (
            <div
              role="alert"
              className="mb-5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs sm:text-sm text-red-200"
            >
              {locale === "ar"
                ? "الخادم مغلق تلقائياً (503): لم يتم ضبط المتغير MANEE_API_KEYS على خادم مَنيع."
                : "Backend failed closed (503): MANEE_API_KEYS is empty/unset on the Manee proxy."}
            </div>
          )}

          {activeTab === "playground" && (
            <PlaygroundView
              locale={locale}
              onScanCompleted={() => void loadTelemetry(auditFilter)}
              onAuthRequired={(status) => {
                setAuthStatus(status === 503 ? "unconfigured" : "missing");
                if (status === 401) setShowKeyModal(true);
              }}
            />
          )}
          {activeTab === "overview" && (
            <OverviewView
              locale={locale}
              summary={summary}
              loading={refreshing}
            />
          )}
          {activeTab === "audit" && (
            <AuditLogView
              locale={locale}
              events={events}
              activeFilter={auditFilter}
              onFilterChange={(nextFilter) => setAuditFilter(nextFilter)}
              loading={refreshing}
            />
          )}
          {activeTab === "integration" && <IntegrationView locale={locale} />}
        </main>
      </div>
    </div>
  );
}
