import {
  Activity,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  FileJson,
  KeyRound,
  RefreshCcw,
  RefreshCw,
  ScrollText,
  ShieldCheck,
  Users,
} from "lucide-react";

import { ActionBadge, OutcomeBadge } from "../components/AuditBadges";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { Alert } from "../components/ui/alert";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/ui/card";
import { Skeleton } from "../components/ui/skeleton";
import { fetchAudit, fetchSummary } from "../lib/api";
import { formatRelative } from "../lib/format";
import { useRequest } from "../lib/use-request";
import type { PageKey } from "../types";

function actionCategory(action: string): "auth" | "refresh" | "key" | "mfa" | "other" {
  if (action.startsWith("refresh")) {
    return "refresh";
  }
  if (action.startsWith("api_key")) {
    return "key";
  }
  if (action.startsWith("mfa")) {
    return "mfa";
  }
  if (
    action.startsWith("login") ||
    action.startsWith("logout") ||
    action.startsWith("authentication") ||
    action.startsWith("csrf") ||
    action.startsWith("session")
  ) {
    return "auth";
  }
  return "other";
}

function ProgressBar({
  value,
  tone,
}: {
  value: number;
  tone: "orange" | "cyan" | "amber";
}) {
  const clamped = Math.max(0, Math.min(100, value));
  const fillClass =
    tone === "orange"
      ? "fill-orange-500"
      : tone === "cyan"
        ? "fill-cyan-500"
        : "fill-amber-500";
  return (
    <div
      className="mt-2 h-2 overflow-hidden rounded-full bg-muted"
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={clamped}
    >
      {/* SVG geometry attributes avoid inline styles, keeping CSP strict. */}
      <svg
        viewBox="0 0 100 8"
        preserveAspectRatio="none"
        className="h-full w-full"
        aria-hidden="true"
      >
        <rect x="0" y="0" width={clamped} height="8" className={fillClass} />
      </svg>
    </div>
  );
}

function ActionIcon({ action }: { action: string }) {
  const category = actionCategory(action);
  if (category === "refresh") {
    return <RefreshCcw className="size-3.5" />;
  }
  if (category === "key") {
    return <KeyRound className="size-3.5" />;
  }
  if (category === "mfa") {
    return <ShieldCheck className="size-3.5" />;
  }
  if (category === "auth") {
    return <Users className="size-3.5" />;
  }
  return <Activity className="size-3.5" />;
}

export function OverviewPage({ onNavigate }: { onNavigate: (page: PageKey) => void }) {
  const summary = useRequest(fetchSummary);
  const audit = useRequest(() => fetchAudit({ limit: 8 }));

  const loading = summary.loading && !summary.data;
  const data = summary.data;
  const recent = audit.data ? [...audit.data].reverse() : [];
  const mfaPercent =
    data && data.users > 0 ? Math.round((data.mfaEnrolledUsers / data.users) * 100) : 0;
  const sessionPercent =
    data && data.totalSessions > 0
      ? Math.round((data.activeSessions / data.totalSessions) * 100)
      : 0;
  const refreshTotal = data ? data.activeRefreshTokens + data.revokedRefreshTokens : 0;
  const refreshPercent =
    data && refreshTotal > 0
      ? Math.round((data.activeRefreshTokens / refreshTotal) * 100)
      : 0;

  return (
    <>
      <PageHeader
        title="Overview"
        description="Workspace activity and security posture at a glance."
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              summary.reload();
              audit.reload();
            }}
            disabled={summary.loading || audit.loading}
          >
            <RefreshCw className={summary.loading ? "animate-spin" : ""} />
            Refresh
          </Button>
        }
      />

      {summary.error ? (
        <Alert variant="destructive" className="mb-6">
          <span>{summary.error}</span>
        </Alert>
      ) : null}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {loading || !data ? (
          Array.from({ length: 4 }).map((_, index) => (
            <div key={index} className="card-shadow rounded-xl border bg-card p-5">
              <div className="flex items-center justify-between">
                <Skeleton className="h-3 w-24" />
                <Skeleton className="h-9 w-9 rounded-lg" />
              </div>
              <Skeleton className="mt-4 h-8 w-16" />
              <Skeleton className="mt-3 h-3 w-32" />
            </div>
          ))
        ) : (
          <>
            <StatCard
              label="Users"
              value={data.users}
              hint={`${data.mfaEnrolledUsers} of ${data.users} enrolled in MFA`}
              icon={<Users />}
              tone="orange"
            />
            <StatCard
              label="Active sessions"
              value={data.activeSessions}
              hint={`${data.totalSessions} total sessions tracked`}
              icon={<Activity />}
              tone="cyan"
            />
            <StatCard
              label="Refresh tokens"
              value={data.activeRefreshTokens}
              hint={`${data.refreshFamilies} ${data.refreshFamilies === 1 ? "family" : "families"} · ${data.revokedRefreshTokens} revoked`}
              icon={<RefreshCcw />}
              tone="amber"
            />
            <StatCard
              label="API keys"
              value={data.apiKeys}
              hint={`${data.todos} todos in the demo workspace`}
              icon={<KeyRound />}
              tone="violet"
            />
          </>
        )}
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader className="flex-row items-start justify-between gap-4 pb-4">
            <div>
              <CardTitle>Recent activity</CardTitle>
              <CardDescription>Latest authentication and admin events.</CardDescription>
            </div>
            <Button variant="ghost" size="sm" onClick={() => onNavigate("audit")}>
              View all
              <ArrowRight />
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            {audit.error ? (
              <div className="px-5 py-6 sm:px-6">
                <Alert variant="destructive">
                  <span>{audit.error}</span>
                </Alert>
              </div>
            ) : audit.loading && !audit.data ? (
              <div className="divide-y border-t">
                {Array.from({ length: 5 }).map((_, index) => (
                  <div key={index} className="flex items-center gap-3 px-5 py-4 sm:px-6">
                    <Skeleton className="h-8 w-8 rounded-lg" />
                    <div className="flex-1 space-y-2">
                      <Skeleton className="h-3 w-40" />
                      <Skeleton className="h-3 w-24" />
                    </div>
                    <Skeleton className="h-5 w-16 rounded-md" />
                  </div>
                ))}
              </div>
            ) : recent.length === 0 ? (
              <EmptyState
                icon={<ScrollText />}
                title="No audit events yet"
                description="Sign-ins, MFA steps, and admin changes will appear here."
                className="border-t"
              />
            ) : (
              <ul className="divide-y border-t">
                {recent.map((event, index) => (
                  <li
                    key={`${event.at}-${event.action}-${index}`}
                    className="flex items-center gap-3 px-5 py-3.5 sm:px-6"
                  >
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
                      <ActionIcon action={event.action} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <ActionBadge action={event.action} />
                        {event.subject ? (
                          <span className="truncate text-xs text-muted-foreground">
                            {event.subject}
                          </span>
                        ) : null}
                      </div>
                      {event.reason ? (
                        <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground/80">
                          {event.reason}
                        </p>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1.5">
                      <OutcomeBadge outcome={event.outcome} />
                      <span
                        className="text-[11px] text-muted-foreground"
                        title={new Date(event.at * 1000).toLocaleString()}
                      >
                        {formatRelative(event.at)}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Security posture</CardTitle>
              <CardDescription>Live counts from the in-memory demo stores.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-5 pt-0">
              {loading || !data ? (
                <div className="space-y-4 pt-2">
                  {Array.from({ length: 3 }).map((_, index) => (
                    <div key={index} className="space-y-2">
                      <Skeleton className="h-3 w-28" />
                      <Skeleton className="h-2 w-full" />
                    </div>
                  ))}
                </div>
              ) : (
                <>
                  <div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">MFA coverage</span>
                      <span className="font-medium tabular-nums">
                        {data.mfaEnrolledUsers}/{data.users}
                      </span>
                    </div>
                    <ProgressBar value={mfaPercent} tone="orange" />
                    <p className="mt-1.5 text-xs text-muted-foreground">
                      {mfaPercent}% of accounts have TOTP enabled
                    </p>
                  </div>

                  <div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Active sessions</span>
                      <span className="font-medium tabular-nums">
                        {data.activeSessions}/{data.totalSessions}
                      </span>
                    </div>
                    <ProgressBar value={sessionPercent} tone="cyan" />
                  </div>

                  <div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Refresh token health</span>
                      <span className="font-medium tabular-nums">
                        {refreshPercent}%
                      </span>
                    </div>
                    <ProgressBar value={refreshPercent} tone="amber" />
                    <p className="mt-1.5 text-xs text-muted-foreground">
                      {data.revokedRefreshTokens} revoked tokens across {data.refreshFamilies}{" "}
                      {data.refreshFamilies === 1 ? "family" : "families"}
                    </p>
                  </div>

                  <div className="flex items-start gap-2.5 rounded-lg border bg-muted/35 px-3 py-2.5 text-xs leading-relaxed text-muted-foreground">
                    <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-primary" />
                    <span>
                      Suspicious refresh reuse automatically revokes the token family and linked
                      sessions.
                    </span>
                  </div>
                </>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Developer resources</CardTitle>
              <CardDescription>Inspect the generated API surface.</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-2 pt-0">
              <a
                href="/docs"
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-3 rounded-lg border px-3 py-2.5 text-sm transition-colors hover:bg-accent"
              >
                <BookOpen className="size-4 text-primary" />
                <span className="font-medium">Scalar API docs</span>
                <ArrowRight className="ml-auto size-3.5 text-muted-foreground" />
              </a>
              <a
                href="/openapi.json"
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-3 rounded-lg border px-3 py-2.5 text-sm transition-colors hover:bg-accent"
              >
                <FileJson className="size-4 text-primary" />
                <span className="font-medium">OpenAPI 3.1 schema</span>
                <ArrowRight className="ml-auto size-3.5 text-muted-foreground" />
              </a>
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
