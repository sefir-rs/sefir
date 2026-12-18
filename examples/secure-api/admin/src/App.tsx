import * as React from "react";

import { BrandMark } from "./components/Brand";
import { Layout } from "./components/Layout";
import { ReauthProvider } from "./components/ReauthProvider";
import { ApiKeysPage } from "./pages/ApiKeysPage";
import { AuditPage } from "./pages/AuditPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RefreshFamiliesPage } from "./pages/RefreshFamiliesPage";
import { SessionsPage } from "./pages/SessionsPage";
import { UsersPage } from "./pages/UsersPage";
import { clearCsrfToken, fetchMe, hasStoredSession, logout } from "./lib/api";
import { useI18n } from "./lib/i18n";
import type { Me, PageKey } from "./types";

const PAGE_KEYS: PageKey[] = [
  "overview",
  "users",
  "sessions",
  "refresh-families",
  "api-keys",
  "audit",
];

function pageFromHash(): PageKey {
  const raw = window.location.hash.replace(/^#\/?/, "");
  return PAGE_KEYS.includes(raw as PageKey) ? (raw as PageKey) : "overview";
}

export default function App() {
  const { t } = useI18n();
  const [status, setStatus] = React.useState<"loading" | "anonymous" | "authenticated">(
    "loading",
  );
  const [user, setUser] = React.useState<Me | null>(null);
  const [page, setPage] = React.useState<PageKey>(pageFromHash);
  const [notice, setNotice] = React.useState<string | null>(null);

  React.useEffect(() => {
    // The CSRF token lives in sessionStorage; without it this tab cannot make
    // authenticated unsafe requests, so show the sign-in screen directly.
    if (!hasStoredSession()) {
      setStatus("anonymous");
      return;
    }
    let cancelled = false;
    fetchMe()
      .then((me) => {
        if (!cancelled) {
          setUser(me);
          setStatus("authenticated");
        }
      })
      .catch(() => {
        if (!cancelled) {
          clearCsrfToken();
          setStatus("anonymous");
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  React.useEffect(() => {
    const onHashChange = () => setPage(pageFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  React.useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setStatus("anonymous");
      setPage("overview");
      setNotice(t("Your session has expired. Please sign in again."));
      clearCsrfToken();
    };
    window.addEventListener("sefir:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sefir:unauthorized", onUnauthorized);
  }, []);

  const navigate = React.useCallback((next: PageKey) => {
    setPage(next);
    const target = `#/${next}`;
    if (window.location.hash !== target) {
      window.location.hash = target;
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const handleAuthenticated = (me: Me) => {
    setUser(me);
    setStatus("authenticated");
    setNotice(null);
    navigate(pageFromHash());
  };

  const handleLogout = async () => {
    try {
      await logout();
    } catch {
      clearCsrfToken();
    }
    setUser(null);
    setStatus("anonymous");
    setNotice(t("You have been signed out."));
  };

  if (status === "loading") {
    return (
      <div className="auth-surface flex min-h-screen items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <BrandMark className="h-12 w-12 animate-pulse shadow-xl shadow-black/15" alt="" />
          <p className="font-mono text-[11px] uppercase tracking-[0.18em] text-muted-foreground">
            {t("Loading admin console")}
          </p>
        </div>
      </div>
    );
  }

  if (status === "anonymous" || !user) {
    return (
      <LoginPage
        onAuthenticated={handleAuthenticated}
        notice={notice}
        onNoticeClear={() => setNotice(null)}
      />
    );
  }

  return (
    <ReauthProvider>
      <Layout page={page} user={user} onNavigate={navigate} onLogout={handleLogout}>
        {page === "overview" ? <OverviewPage onNavigate={navigate} /> : null}
        {page === "users" ? <UsersPage /> : null}
        {page === "sessions" ? <SessionsPage /> : null}
        {page === "refresh-families" ? <RefreshFamiliesPage /> : null}
        {page === "api-keys" ? <ApiKeysPage /> : null}
        {page === "audit" ? <AuditPage /> : null}
      </Layout>
    </ReauthProvider>
  );
}
