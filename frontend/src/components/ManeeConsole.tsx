"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  CheckCircle2,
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
  getDefaultEnvApiKey,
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
  const [showKeyBanner, setShowKeyBanner] = useState<boolean>(false);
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
          setShowKeyBanner(false);
        } catch (err) {
          if (err instanceof ManeeApiError && err.status === 503) {
            setAuthStatus("unconfigured");
          } else if (err instanceof ManeeApiError && err.status === 401) {
            const envDefault = getDefaultEnvApiKey();
            if (envDefault && effectiveKey !== envDefault && overrideKey === undefined) {
              try {
                const [s2, ev2] = await Promise.all([
                  fetchAuditSummary(envDefault),
                  fetchAuditEvents(filterAction, 80, envDefault),
                ]);
                setStoredApiKey("");
                setApiKey(envDefault);
                setApiKeyDraft(envDefault);
                setSummary(s2);
                setEvents(ev2.events);
                setAuthStatus("ok");
                setShowKeyBanner(false);
                return;
              } catch {
                // Fall through to missing auth prompt
              }
            }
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
    setShowKeyBanner(false);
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

  const keyIsActive = isOnline && authStatus === "ok" && Boolean(apiKey);

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/30 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Navigation */}
      <aside
        className={`fixed lg:sticky top-0 z-40 h-screen w-64 shrink-0 bg-white border-e border-slate-200 flex flex-col transition-transform duration-200 ${
          mobileNavOpen
            ? "translate-x-0 shadow-lg lg:shadow-none"
            : locale === "ar"
            ? "translate-x-full lg:translate-x-0"
            : "-translate-x-full lg:translate-x-0"
        }`}
      >
        {/* Brand Block */}
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-emerald-700" />
            </div>
            <div className="min-w-0">
              <div className="flex items-baseline gap-1.5">
                <span className="text-base font-bold text-slate-900 truncate">
                  {t.brandName}
                </span>
                <span className="font-mono text-xs font-semibold text-teal-700">
                  {t.brandEn}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 truncate">
                {t.brandTagline}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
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
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm transition-colors text-start ${
                  isActive
                    ? "bg-emerald-50 text-emerald-800 border border-emerald-200 font-semibold"
                    : "text-slate-600 hover:text-slate-900 hover:bg-slate-50 border border-transparent font-medium"
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    isActive ? "text-emerald-700" : "text-slate-400"
                  }`}
                />
                <span className="truncate">{item.label[locale]}</span>
              </button>
            );
          })}
        </nav>

        {/* Backend Endpoint Info Footer */}
        <div className="p-4 border-t border-slate-200">
          <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-1.5 text-slate-700">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-medium text-slate-500">
                {locale === "ar" ? "خادم البوابة" : "Gateway"}
              </span>
              <span className="font-mono font-semibold text-slate-700" dir="ltr">
                {health ? `v${health.version}` : "v0.2.0"}
              </span>
            </div>
            <div
              dir="ltr"
              className="font-mono text-[11px] text-slate-700 bg-white border border-slate-200 rounded-lg px-2.5 py-1.5 truncate"
              title={MANEE_API_URL}
            >
              {MANEE_API_URL}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Sticky Top Bar */}
        <header className="sticky top-0 z-20 h-16 bg-white/90 backdrop-blur border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-50"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-sm sm:text-base font-bold text-slate-900 truncate">
                {currentNav.label[locale]}
              </h1>
              <p className="hidden sm:block text-xs text-slate-500 truncate">
                {currentNav.subtitle[locale]}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            {/* Live Connection Status */}
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-xs font-semibold border ${
                isOnline
                  ? "bg-emerald-50 border-emerald-200 text-emerald-700"
                  : "bg-rose-50 border-rose-200 text-rose-700"
              }`}
            >
              {isOnline ? (
                <Wifi className="w-3.5 h-3.5 text-emerald-600" />
              ) : (
                <WifiOff className="w-3.5 h-3.5 text-rose-600" />
              )}
              <span className="hidden sm:inline">
                {isOnline ? t.connected : t.offline}
              </span>
            </span>

            {/* API Key Status / Toggle Pill */}
            <button
              type="button"
              onClick={() => setShowKeyBanner((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                authStatus === "missing"
                  ? "bg-amber-50 border-amber-200 text-amber-800 hover:bg-amber-100"
                  : keyIsActive
                  ? "bg-emerald-50 border-emerald-200 text-emerald-700 hover:bg-emerald-100"
                  : "bg-white border-slate-200 text-slate-700 hover:bg-slate-50"
              }`}
            >
              {keyIsActive ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              ) : (
                <KeyRound className="w-3.5 h-3.5" />
              )}
              <span className="hidden md:inline">
                {keyIsActive
                  ? locale === "ar"
                    ? "مفتاح API مفعّل"
                    : "API Key Active"
                  : locale === "ar"
                  ? "مفتاح API"
                  : "API Key"}
              </span>
            </button>

            {/* Refresh */}
            <button
              type="button"
              onClick={() => void loadTelemetry(auditFilter)}
              disabled={refreshing}
              aria-label={t.refresh}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 transition-colors"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-emerald-600" : "text-slate-500"}`}
              />
              <span className="hidden md:inline">{t.refresh}</span>
            </button>

            {/* AR / EN Direction Switcher */}
            <button
              type="button"
              onClick={toggleLocale}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-xs font-semibold text-slate-700 transition-colors"
            >
              <Globe className="w-3.5 h-3.5 text-teal-700" />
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
              className="mb-5 rounded-2xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs sm:text-sm text-amber-900 flex flex-wrap items-center justify-between gap-2"
            >
              <div>
                <span className="font-semibold">{t.offlineBannerTitle} — </span>
                <span className="text-amber-800">{t.offlineBannerBody}</span>
              </div>
              <code
                dir="ltr"
                className="font-mono text-xs bg-white px-2.5 py-1 rounded-lg border border-amber-200 text-amber-900"
              >
                uvicorn manee.proxy.app:app --port 8000
              </code>
            </div>
          )}

          {/* Collapsible API Key Banner: auto-hidden once active unless user clicks header pill */}
          {isOnline && (authStatus === "missing" || showKeyBanner) && (
            <form
              onSubmit={handleSaveApiKey}
              className="mb-5 rounded-2xl border border-slate-200 bg-white shadow-sm px-4 py-3.5 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="text-xs sm:text-sm text-slate-800">
                <span className="font-semibold text-slate-900">
                  {locale === "ar"
                    ? "مفتاح Manee API (X-API-Key): "
                    : "Manee API Key (X-API-Key): "}
                </span>
                <span className="text-slate-600">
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
                  className="flex-1 sm:w-64 rounded-lg bg-slate-50 border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <button
                  type="submit"
                  className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold transition-colors shadow-sm"
                >
                  {locale === "ar" ? "حفظ وتفعيل" : "Apply Key"}
                </button>
                {keyIsActive && (
                  <button
                    type="button"
                    onClick={() => setShowKeyBanner(false)}
                    aria-label="Close"
                    className="p-1.5 rounded-lg bg-white border border-slate-200 text-slate-500 hover:bg-slate-50 hover:text-slate-800"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </form>
          )}

          {isOnline && authStatus === "unconfigured" && (
            <div
              role="alert"
              className="mb-5 rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs sm:text-sm text-rose-800"
            >
              {locale === "ar"
                ? "الخادم مغلق تلقائياً (503): لم يتم ضبط المتغير MANEE_API_KEYS على خادم مَنيع."
                : "Backend failed closed (503): MANEE_API_KEYS is empty/unset on the Manee proxy."}
            </div>
          )}

          {activeTab === "playground" && (
            <PlaygroundView
              locale={locale}
              upstreamReady={Boolean(health?.upstream_ready)}
              defaultModel={health?.upstream_default_model ?? null}
              onScanCompleted={() => void loadTelemetry(auditFilter)}
              onAuthRequired={(status) => {
                setAuthStatus(status === 503 ? "unconfigured" : "missing");
                if (status === 401) setShowKeyBanner(true);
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
