import {
  BookOpen,
  ExternalLink,
  FileJson,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  MonitorSmartphone,
  RefreshCcw,
  ScrollText,
  Users,
  X,
} from "lucide-react";
import * as React from "react";

import { initials } from "../lib/format";
import { cn } from "../lib/utils";
import type { Me, PageKey } from "../types";
import { BrandMark } from "./Brand";
import { LocaleToggle } from "./LocaleToggle";
import { ThemeToggle } from "./ThemeProvider";
import { useI18n } from "../lib/i18n";

interface NavItem {
  key: PageKey;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "users", label: "Users", icon: Users },
  { key: "sessions", label: "Sessions", icon: MonitorSmartphone },
  { key: "refresh-families", label: "Refresh tokens", icon: RefreshCcw },
  { key: "api-keys", label: "API keys", icon: KeyRound },
  { key: "audit", label: "Audit log", icon: ScrollText },
];

function SidebarContent({
  page,
  user,
  onNavigate,
  onLogout,
  onClose,
}: {
  page: PageKey;
  user: Me;
  onNavigate: (page: PageKey) => void;
  onLogout: () => void;
  onClose?: () => void;
}) {
  const { t } = useI18n();
  return (
    <>
      <div className="flex h-16 shrink-0 items-center justify-between gap-3 border-b border-sidebar-border px-5">
        <div className="flex items-center gap-3">
          <BrandMark className="h-9 w-9 shadow-lg shadow-black/30 ring-1 ring-white/10" alt="" />
          <div className="leading-tight">
            <p className="text-[15px] font-semibold tracking-tight text-white">Sefir</p>
            <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-sidebar-muted">
              {t("Admin Console")}
            </p>
          </div>
        </div>
        {onClose ? (
          <button
            type="button"
            onClick={onClose}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-sidebar-muted transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-primary"
            aria-label={t("Close navigation")}
          >
            <X className="size-4" />
          </button>
        ) : null}
      </div>

      <div className="px-4 pt-4">
        <div className="rounded-xl border border-white/8 bg-white/[0.045] px-3.5 py-3">
          <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-sidebar-muted">
            {t("Workspace")}
          </p>
          <p className="mt-1 text-sm font-medium text-white">{t("Secure API Demo")}</p>
          <p className="mt-1.5 flex items-center gap-1.5 text-xs text-sidebar-muted">
            <span className="h-1.5 w-1.5 rounded-full bg-sidebar-primary shadow-[0_0_0_3px_rgba(127,224,184,0.14)]" />
            {t("Local development")}
          </p>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-5" aria-label={t("Admin navigation")}>
        <p className="px-3 pb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-sidebar-muted">
          {t("Manage")}
        </p>
        <ul className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = item.key === page;
            return (
              <li key={item.key}>
                <button
                  type="button"
                  onClick={() => onNavigate(item.key)}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-primary",
                    active
                      ? "bg-white/10 font-medium text-white shadow-inner ring-1 ring-inset ring-white/10"
                      : "text-sidebar-muted hover:bg-white/[0.055] hover:text-sidebar-foreground",
                  )}
                >
                  <Icon
                    className={cn(
                      "size-4 shrink-0",
                      active ? "text-sidebar-primary" : "text-sidebar-muted",
                    )}
                  />
                  <span>{t(item.label)}</span>
                  {active ? (
                    <span className="ml-auto h-1.5 w-1.5 rounded-full bg-sidebar-primary" />
                  ) : null}
                </button>
              </li>
            );
          })}
        </ul>

        <p className="mt-6 px-3 pb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-sidebar-muted">
          {t("Resources")}
        </p>
        <div className="space-y-1">
          <a
            href="/docs"
            target="_blank"
            rel="noreferrer"
            className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-sidebar-muted transition-colors hover:bg-white/[0.055] hover:text-sidebar-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-primary"
          >
            <BookOpen className="size-4 shrink-0" />
            <span>{t("API docs")}</span>
            <ExternalLink className="ml-auto size-3.5 opacity-60" />
          </a>
          <a
            href="/openapi.json"
            target="_blank"
            rel="noreferrer"
            className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-sidebar-muted transition-colors hover:bg-white/[0.055] hover:text-sidebar-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-primary"
          >
            <FileJson className="size-4 shrink-0" />
            <span>{t("OpenAPI schema")}</span>
            <ExternalLink className="ml-auto size-3.5 opacity-60" />
          </a>
        </div>
      </nav>

      <div className="border-t border-sidebar-border p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-sidebar-primary/15 text-xs font-semibold text-sidebar-primary ring-1 ring-inset ring-white/10">
            {initials(user.subject)}
          </div>
          <div className="min-w-0 flex-1 leading-tight">
            <p className="truncate text-sm font-medium text-white">{user.subject}</p>
            <p className="truncate text-xs text-sidebar-muted">
              {user.roles.length > 0 ? user.roles.join(", ") : t("Signed in")}
            </p>
          </div>
          <button
            type="button"
            onClick={onLogout}
            title={t("Sign out")}
            aria-label={t("Sign out")}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-sidebar-muted transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-primary"
          >
            <LogOut className="size-4" />
          </button>
        </div>
      </div>
    </>
  );
}

export function Layout({
  page,
  user,
  onNavigate,
  onLogout,
  children,
}: {
  page: PageKey;
  user: Me;
  onNavigate: (page: PageKey) => void;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const { t } = useI18n();
  const [mobileOpen, setMobileOpen] = React.useState(false);

  React.useEffect(() => {
    setMobileOpen(false);
  }, [page]);

  React.useEffect(() => {
    if (!mobileOpen) {
      return;
    }
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen]);

  const activeItem = NAV_ITEMS.find((item) => item.key === page) ?? NAV_ITEMS[0]!;

  return (
    <div className="min-h-screen bg-background">
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground lg:flex">
        <SidebarContent
          page={page}
          user={user}
          onNavigate={onNavigate}
          onLogout={onLogout}
        />
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true">
          <button
            type="button"
            className="absolute inset-0 bg-black/55 backdrop-blur-[2px]"
            aria-label={t("Close navigation overlay")}
            onClick={() => setMobileOpen(false)}
          />
          <aside className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col bg-sidebar text-sidebar-foreground shadow-2xl">
            <SidebarContent
              page={page}
              user={user}
              onNavigate={(next) => {
                onNavigate(next);
                setMobileOpen(false);
              }}
              onLogout={onLogout}
              onClose={() => setMobileOpen(false)}
            />
          </aside>
        </div>
      ) : null}

      <div className="flex min-h-screen flex-col lg:pl-64">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-border/80 bg-background/85 px-4 backdrop-blur-md sm:px-6 lg:px-8">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-card text-foreground card-shadow lg:hidden"
            aria-label={t("Open navigation")}
          >
            <Menu className="size-4" />
          </button>

          <div className="flex min-w-0 items-center gap-2 text-sm">
            <span className="hidden font-mono text-[11px] uppercase tracking-[0.14em] text-muted-foreground sm:inline">
              {t("Admin")}
            </span>
            <span className="hidden text-muted-foreground/50 sm:inline">/</span>
            <span className="truncate font-medium text-foreground">{t(activeItem.label)}</span>
          </div>

          <div className="ml-auto flex items-center gap-2 sm:gap-2.5">
            <span className="hidden items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-1.5 text-[11px] font-medium text-muted-foreground sm:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {t("Local demo")}
            </span>
            <LocaleToggle />
            <ThemeToggle />
            <div className="ml-0.5 flex h-8 w-8 items-center justify-center rounded-full bg-primary/10 text-[11px] font-semibold text-primary ring-1 ring-inset ring-primary/15 sm:hidden">
              {initials(user.subject)}
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
          <div key={page} className="page-enter">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
