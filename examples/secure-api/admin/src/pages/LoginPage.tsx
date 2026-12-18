import {
  ArrowLeft,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  MonitorSmartphone,
  ScrollText,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import * as React from "react";

import iconUrl from "../assets/sefir-icon.svg";
import { BrandMark } from "../components/Brand";
import { LocaleToggle } from "../components/LocaleToggle";
import { ThemeToggle } from "../components/ThemeProvider";
import { Alert } from "../components/ui/alert";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { ApiError, errorMessage, fetchMe, login, verifyMfa } from "../lib/api";
import { useI18n } from "../lib/i18n";
import type { Me } from "../types";

const HIGHLIGHTS = [
  {
    icon: MonitorSmartphone,
    title: "Session control",
    body: "Inspect active sessions and revoke access in one step.",
  },
  {
    icon: KeyRound,
    title: "Scoped API keys",
    body: "Issue, review, and revoke keys without exposing secrets.",
  },
  {
    icon: ScrollText,
    title: "Auditable actions",
    body: "Every login, MFA step, and admin change leaves a trace.",
  },
];

export function LoginPage({
  onAuthenticated,
  notice,
  onNoticeClear,
}: {
  onAuthenticated: (user: Me) => void;
  notice?: string | null;
  onNoticeClear?: () => void;
}) {
  const { t } = useI18n();
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [challenge, setChallenge] = React.useState<string | null>(null);
  const [mfaCode, setMfaCode] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const handleLogin = async (event: React.FormEvent) => {
    event.preventDefault();
    if (loading) {
      return;
    }
    onNoticeClear?.();
    setError(null);
    if (!username.trim() || !password) {
      setError(t("Enter your username and password."));
      return;
    }
    setLoading(true);
    try {
      const response = await login(username.trim(), password);
      if (response.mfaRequired && response.challenge) {
        setChallenge(response.challenge);
        setMfaCode("");
        setPassword("");
      } else {
        const me = await fetchMe();
        onAuthenticated(me);
      }
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setLoading(false);
    }
  };

  const handleVerify = async (event: React.FormEvent) => {
    event.preventDefault();
    if (loading || !challenge) {
      return;
    }
    setError(null);
    if (!mfaCode.trim()) {
      setError(t("Enter a code from your authenticator app or a recovery code."));
      return;
    }
    setLoading(true);
    try {
      await verifyMfa(challenge, mfaCode.trim());
      const me = await fetchMe();
      onAuthenticated(me);
    } catch (caught) {
      // The server consumes a challenge before checking the code, so the user
      // must restart from the password step after any failed attempt.
      const message =
        caught instanceof ApiError && caught.code === "unauthorized"
          ? t("Invalid authentication code. Please sign in again.")
          : errorMessage(caught);
      setChallenge(null);
      setMfaCode("");
      setError(message);
    } finally {
      setLoading(false);
    }
  };

  const resetChallenge = () => {
    setChallenge(null);
    setMfaCode("");
    setError(null);
  };

  const fillDemoAdmin = () => {
    setUsername("admin");
    setPassword("admin-demo-password");
    setError(null);
    onNoticeClear?.();
  };

  return (
    <div className="auth-surface relative min-h-screen">
      <div className="absolute right-4 top-4 z-20 flex items-center gap-2 sm:right-6 sm:top-6">
        <LocaleToggle />
        <ThemeToggle />
      </div>

      <div className="mx-auto grid min-h-screen w-full max-w-[1320px] grid-cols-1 items-stretch gap-0 px-4 py-6 sm:px-6 lg:grid-cols-[1.05fr_0.95fr] lg:gap-10 lg:px-8 lg:py-8">
        <section className="auth-brand-panel relative hidden overflow-hidden rounded-[28px] p-10 text-white lg:flex lg:flex-col xl:p-12">
          <div className="relative z-10 flex items-center gap-3">
            <BrandMark className="h-11 w-11 shadow-xl shadow-black/30 ring-1 ring-white/10" alt="" />
            <div className="leading-tight">
              <p className="text-lg font-semibold tracking-tight">Sefir</p>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-slate-300/60">
                {t("Admin Console")}
              </p>
            </div>
          </div>

          <div className="relative z-10 my-auto max-w-xl py-14">
            <span className="inline-flex items-center gap-2 rounded-full border border-white/12 bg-white/[0.06] px-3 py-1 font-mono text-[11px] uppercase tracking-[0.14em] text-amber-100/85">
              <Sparkles className="size-3.5 text-amber-300" />
              {t("Secure API workspace")}
            </span>
            <h1 className="mt-5 text-[40px] font-semibold leading-[1.08] tracking-tight text-balance xl:text-[46px]">
              {t("Operate your API with calm confidence.")}
            </h1>
            <p className="mt-5 max-w-md text-[15px] leading-relaxed text-slate-300/70">
              {t("A focused control room for authentication, sessions, keys, and the audit trail — wired straight into Sefir's secure defaults.")}
            </p>

            <ul className="mt-10 space-y-4">
              {HIGHLIGHTS.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.title} className="flex items-start gap-3.5">
                    <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-white/[0.07] text-cyan-200">
                      <Icon className="size-4" />
                    </span>
                    <div>
                      <p className="text-sm font-medium text-white">{t(item.title)}</p>
                      <p className="mt-0.5 text-sm leading-relaxed text-slate-300/60">
                        {t(item.body)}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="relative z-10 flex items-center gap-2 text-xs text-slate-400/80">
            <ShieldCheck className="size-4 text-cyan-300/80" />
            {t("Secure by default. Built for Sefir.")}
          </div>

          <img
            src={iconUrl}
            alt=""
            aria-hidden="true"
            className="pointer-events-none absolute -bottom-24 -right-24 h-[420px] w-[420px] rotate-[-8deg] rounded-[26%] opacity-[0.07] blur-[0.5px]"
          />
        </section>

        <section className="flex flex-col justify-center py-8 lg:py-10">
          <div className="mx-auto w-full max-w-[420px]">
            <div className="mb-8 flex items-center gap-3 lg:hidden">
              <BrandMark className="h-10 w-10 shadow-lg shadow-black/15 ring-1 ring-black/5" alt="" />
              <div className="leading-tight">
                <p className="text-lg font-semibold tracking-tight">Sefir</p>
                <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted-foreground">
                  {t("Admin Console")}
                </p>
              </div>
            </div>

            <div className="card-shadow rounded-2xl border bg-card p-6 sm:p-8">
              {!challenge ? (
                <>
                  <div className="mb-6">
                    <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-primary">
                      {t("Welcome back")}
                    </p>
                    <h2 className="mt-2 text-2xl font-semibold tracking-tight">
                      {t("Sign in to continue")}
                    </h2>
                    <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">
                      {t("Use an administrator account for this workspace.")}
                    </p>
                  </div>

                  {notice ? (
                    <Alert variant="info" className="mb-4">
                      <ShieldCheck />
                      <span>{notice}</span>
                    </Alert>
                  ) : null}

                  {error ? (
                    <Alert variant="destructive" className="mb-4">
                      <span>{error}</span>
                    </Alert>
                  ) : null}

                  <form onSubmit={handleLogin} className="space-y-4" noValidate>
                    <div className="space-y-2">
                      <Label htmlFor="login-username">{t("Username")}</Label>
                      <Input
                        id="login-username"
                        name="username"
                        autoComplete="username"
                        autoFocus
                        placeholder="admin"
                        value={username}
                        onChange={(event) => setUsername(event.target.value)}
                        disabled={loading}
                      />
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <Label htmlFor="login-password">{t("Password")}</Label>
                      </div>
                      <div className="relative">
                        <Input
                          id="login-password"
                          name="password"
                          type={showPassword ? "text" : "password"}
                          autoComplete="current-password"
                          placeholder={t("Enter your password")}
                          value={password}
                          onChange={(event) => setPassword(event.target.value)}
                          disabled={loading}
                          className="pr-10"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((current) => !current)}
                          className="absolute right-1.5 top-1/2 inline-flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          aria-label={showPassword ? t("Hide password") : t("Show password")}
                        >
                          {showPassword ? (
                            <EyeOff className="size-4" />
                          ) : (
                            <Eye className="size-4" />
                          )}
                        </button>
                      </div>
                    </div>

                    <Button type="submit" className="mt-2 h-10 w-full" disabled={loading}>
                      {loading ? <Loader2 className="animate-spin" /> : null}
                      {loading ? t("Signing in…") : t("Sign in")}
                    </Button>
                  </form>

                  <div className="mt-6 rounded-xl border border-dashed bg-muted/45 px-4 py-3">
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                          {t("Demo workspace")}
                        </p>
                        <p className="mt-1 break-all font-mono text-[11px] leading-relaxed text-foreground sm:text-xs">
                          admin / admin-demo-password
                        </p>
                      </div>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={fillDemoAdmin}
                        disabled={loading}
                      >
                        {t("Use demo")}
                      </Button>
                    </div>
                  </div>
                </>
              ) : (
                <>
                  <div className="mb-6">
                    <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl bg-primary/10 text-primary">
                      <ShieldCheck className="size-5" />
                    </div>
                    <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-primary">
                      {t("Two-factor verification")}
                    </p>
                    <h2 className="mt-2 text-2xl font-semibold tracking-tight">
                      {t("Confirm it's you")}
                    </h2>
                    <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">
                      {t("Enter the 6-digit code from your authenticator app for {username}, or use one of your recovery codes.", { username: username.trim() })}
                    </p>
                  </div>

                  {error ? (
                    <Alert variant="destructive" className="mb-4">
                      <span>{error}</span>
                    </Alert>
                  ) : null}

                  <form onSubmit={handleVerify} className="space-y-4" noValidate>
                    <div className="space-y-2">
                      <Label htmlFor="login-mfa-code">{t("Authentication code")}</Label>
                      <Input
                        id="login-mfa-code"
                        name="code"
                        inputMode="text"
                        autoComplete="one-time-code"
                        autoFocus
                        placeholder={t("123456 or recovery code")}
                        value={mfaCode}
                        onChange={(event) => setMfaCode(event.target.value)}
                        disabled={loading}
                        className="h-10 font-mono tracking-wide"
                      />
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {t("The challenge is single-use and expires in 5 minutes. A failed attempt requires starting over.")}
                      </p>
                    </div>

                    <Button type="submit" className="h-10 w-full" disabled={loading}>
                      {loading ? <Loader2 className="animate-spin" /> : null}
                      {loading ? t("Verifying…") : t("Verify and sign in")}
                    </Button>

                    <Button
                      variant="ghost"
                      className="w-full"
                      onClick={resetChallenge}
                      disabled={loading}
                    >
                      <ArrowLeft />
                      {t("Use another account")}
                    </Button>
                  </form>
                </>
              )}
            </div>

            <p className="mt-5 text-center text-xs leading-relaxed text-muted-foreground">
              {t("Local development template · Session cookie and CSRF protected")}
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
