"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Code2,
  FileSearch,
  Globe,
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
  MANEE_API_URL,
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
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [auditFilter, setAuditFilter] = useState<string>("ALL");
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const t = COPY[locale];
  const currentNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  // Sync HTML dir & lang attributes whenever AR / EN changes
  useEffect(() => {
    document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
    document.documentElement.lang = locale;
  }, [locale]);

  const loadTelemetry = useCallback(async (filterAction: string) => {
    setRefreshing(true);
    try {
      const [h, s, ev] = await Promise.all([
        fetchHealth(),
        fetchAuditSummary(),
        fetchAuditEvents(filterAction, 80),
      ]);
      setHealth(h);
      setIsOnline(h.status === "ok");
      setSummary(s);
      setEvents(ev.events);
    } catch {
      setIsOnline(false);
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadTelemetry(auditFilter);
  }, [auditFilter, loadTelemetry]);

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

          {activeTab === "playground" && (
            <PlaygroundView
              locale={locale}
              onScanCompleted={() => void loadTelemetry(auditFilter)}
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
