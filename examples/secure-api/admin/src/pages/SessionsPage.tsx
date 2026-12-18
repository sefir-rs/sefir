import { LogOut, MonitorSmartphone, RefreshCw } from "lucide-react";
import * as React from "react";

import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { useReauth } from "../components/ReauthProvider";
import { useToast } from "../components/Toast";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardContent } from "../components/ui/card";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { errorMessage, fetchSessions, revokeSession } from "../lib/api";
import { formatDateTime, formatRelative, shortId } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { cn } from "../lib/utils";
import { useRequest } from "../lib/use-request";
import type { AdminSession } from "../types";

type Filter = "all" | "active" | "expired";

export function SessionsPage() {
  const { t } = useI18n();
  const sessions = useRequest(fetchSessions);
  const { toast } = useToast();
  const reauth = useReauth();
  const [filter, setFilter] = React.useState<Filter>("all");
  const [selected, setSelected] = React.useState<AdminSession | null>(null);
  const [revoking, setRevoking] = React.useState(false);

  const all = sessions.data ?? [];
  const activeCount = all.filter((session) => session.active).length;
  const expiredCount = all.length - activeCount;
  const filtered = all.filter((session) => {
    if (filter === "active") {
      return session.active;
    }
    if (filter === "expired") {
      return !session.active;
    }
    return true;
  });

  const confirmRevoke = async () => {
    if (!selected) {
      return;
    }
    setRevoking(true);
    try {
      await reauth.run(() => revokeSession(selected.id));
      toast({
        title: t("Session revoked"),
        description: t("Session {id} was removed immediately.", { id: shortId(selected.id, 8) }),
        tone: "success",
      });
      setSelected(null);
      sessions.reload();
    } catch (caught) {
      toast({ title: t("Could not revoke session"), description: errorMessage(caught), tone: "error" });
      setSelected(null);
    } finally {
      setRevoking(false);
    }
  };

  const filters: Array<{ key: Filter; label: string; count: number }> = [
    { key: "all", label: t("All"), count: all.length },
    { key: "active", label: t("Active"), count: activeCount },
    { key: "expired", label: t("Expired"), count: expiredCount },
  ];

  return (
    <>
      <PageHeader
        title={t("Sessions")}
        description={t("Opaque server-side sessions. Revoking a session signs that client out immediately.")}
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={sessions.reload}
            disabled={sessions.loading}
          >
            <RefreshCw className={sessions.loading ? "animate-spin" : ""} />
            {t("Refresh")}
          </Button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-1.5 rounded-lg border bg-card p-1 card-shadow w-fit">
        {filters.map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => setFilter(item.key)}
            className={cn(
              "inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
              filter === item.key
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
          >
            {item.label}
            <span className="tabular-nums opacity-70">{item.count}</span>
          </button>
        ))}
      </div>

      <Card>
        <CardContent className="p-0">
          {sessions.error ? (
            <div className="px-6 py-10 text-center text-sm text-destructive">
              {sessions.error}
            </div>
          ) : sessions.loading && !sessions.data ? (
            <div className="divide-y">
              {Array.from({ length: 4 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-6 py-4">
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-44" />
                    <Skeleton className="h-3 w-28" />
                  </div>
                  <Skeleton className="h-5 w-16 rounded-md" />
                  <Skeleton className="h-8 w-20 rounded-md" />
                </div>
              ))}
            </div>
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<MonitorSmartphone />}
              title={t("No sessions in this view")}
              description={t("New sign-ins create opaque sessions that appear here.")}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Session")}</TableHead>
                  <TableHead>{t("Roles")}</TableHead>
                  <TableHead>{t("Created")}</TableHead>
                  <TableHead>{t("Last seen")}</TableHead>
                  <TableHead>{t("Idle expiry")}</TableHead>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead className="text-right">{t("Action")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((session) => (
                  <TableRow key={session.id}>
                    <TableCell>
                      <div className="min-w-0">
                        <p className="font-medium leading-tight text-foreground">
                          {session.subject}
                        </p>
                        <p
                          className="mt-0.5 font-mono text-[11px] text-muted-foreground"
                          title={session.id}
                        >
                          {shortId(session.id, 12)}
                        </p>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {session.roles.map((role) => (
                          <Badge key={role} variant="secondary">
                            {role}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      <span title={new Date(session.createdAt * 1000).toLocaleString()}>
                        {formatRelative(session.createdAt)}
                      </span>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDateTime(session.lastSeenAt)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      <span title={t("Absolute expiry: {date}", { date: formatDateTime(session.absoluteExpiresAt) })}>
                        {formatDateTime(session.idleExpiresAt)}
                      </span>
                    </TableCell>
                    <TableCell>
                      {session.active ? (
                        <Badge variant="success">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                          {t("Active")}
                        </Badge>
                      ) : (
                        <Badge variant="muted">{t("Expired")}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                        disabled={!session.active}
                        onClick={() => setSelected(session)}
                      >
                        <LogOut />
                        {t("Revoke")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={selected !== null}
        onOpenChange={(open) => (!open ? setSelected(null) : undefined)}
        title={t("Revoke this session?")}
        description={
          selected
            ? t("The client signed in as {subject} will be signed out immediately. This action cannot be undone.", { subject: selected.subject })
            : ""
        }
        confirmLabel={t("Revoke session")}
        loading={revoking}
        onConfirm={confirmRevoke}
      />
    </>
  );
}
