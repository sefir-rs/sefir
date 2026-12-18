import { Check, Copy, Info, RefreshCcw, RefreshCw, ShieldOff } from "lucide-react";
import * as React from "react";

import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { useReauth } from "../components/ReauthProvider";
import { useToast } from "../components/Toast";
import { Alert } from "../components/ui/alert";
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
import { errorMessage, fetchRefreshFamilies, revokeRefreshFamily } from "../lib/api";
import { copyToClipboard, formatDate, formatRelative, shortId } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { cn } from "../lib/utils";
import { useRequest } from "../lib/use-request";
import type { AdminRefreshFamily } from "../types";

type Filter = "all" | "active" | "revoked";

export function RefreshFamiliesPage() {
  const { t } = useI18n();
  const families = useRequest(fetchRefreshFamilies);
  const { toast } = useToast();
  const reauth = useReauth();
  const [filter, setFilter] = React.useState<Filter>("all");
  const [selected, setSelected] = React.useState<AdminRefreshFamily | null>(null);
  const [revoking, setRevoking] = React.useState(false);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  const all = families.data ?? [];
  const activeCount = all.filter((family) => !family.revoked && family.activeTokens > 0).length;
  const revokedCount = all.filter((family) => family.revoked).length;
  const filtered = all.filter((family) => {
    if (filter === "active") {
      return !family.revoked && family.activeTokens > 0;
    }
    if (filter === "revoked") {
      return family.revoked;
    }
    return true;
  });

  const copyFamily = async (familyId: string) => {
    try {
      await copyToClipboard(familyId);
      setCopiedId(familyId);
      window.setTimeout(() => setCopiedId((current) => (current === familyId ? null : current)), 1600);
    } catch {
      toast({ title: t("Copy failed"), tone: "error" });
    }
  };

  const confirmRevoke = async () => {
    if (!selected) {
      return;
    }
    setRevoking(true);
    try {
      await reauth.run(() => revokeRefreshFamily(selected.familyId));
      toast({
        title: t("Refresh family revoked"),
        description: t("The token family and its linked sessions are now invalid."),
        tone: "success",
      });
      setSelected(null);
      families.reload();
    } catch (caught) {
      toast({
        title: t("Could not revoke family"),
        description: errorMessage(caught),
        tone: "error",
      });
      setSelected(null);
    } finally {
      setRevoking(false);
    }
  };

  const filters: Array<{ key: Filter; label: string; count: number }> = [
    { key: "all", label: t("All"), count: all.length },
    { key: "active", label: t("Active"), count: activeCount },
    { key: "revoked", label: t("Revoked"), count: revokedCount },
  ];

  return (
    <>
      <PageHeader
        title={t("Refresh tokens")}
        description={t("Rotating refresh-token families grouped from stored hashes. Raw tokens are never exposed.")}
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={families.reload}
            disabled={families.loading}
          >
            <RefreshCw className={families.loading ? "animate-spin" : ""} />
            {t("Refresh")}
          </Button>
        }
      />

      <Alert variant="info" className="mb-4">
        <Info />
        <span>
          {t("Revoking a family invalidates every token in it and signs out all sessions linked to that family.")}
        </span>
      </Alert>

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
          {families.error ? (
            <div className="px-6 py-10 text-center text-sm text-destructive">
              {families.error}
            </div>
          ) : families.loading && !families.data ? (
            <div className="divide-y">
              {Array.from({ length: 3 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-6 py-4">
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-40" />
                    <Skeleton className="h-3 w-24" />
                  </div>
                  <Skeleton className="h-5 w-16 rounded-md" />
                  <Skeleton className="h-8 w-24 rounded-md" />
                </div>
              ))}
            </div>
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<RefreshCcw />}
              title={t("No refresh families in this view")}
              description={t("Signing in starts a refresh-token family linked to a session.")}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Family")}</TableHead>
                  <TableHead>{t("Subject")}</TableHead>
                  <TableHead>{t("Roles")}</TableHead>
                  <TableHead>{t("Tokens")}</TableHead>
                  <TableHead>{t("Created")}</TableHead>
                  <TableHead>{t("Expires")}</TableHead>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead className="text-right">{t("Action")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((family) => (
                  <TableRow key={family.familyId}>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <span
                          className="font-mono text-xs text-foreground"
                          title={family.familyId}
                        >
                          {shortId(family.familyId, 12)}
                        </span>
                        <button
                          type="button"
                          onClick={() => copyFamily(family.familyId)}
                          className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          aria-label={t("Copy family id")}
                          title={t("Copy family id")}
                        >
                          {copiedId === family.familyId ? (
                            <Check className="size-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="size-3.5" />
                          )}
                        </button>
                      </div>
                    </TableCell>
                    <TableCell className="font-medium">{family.subject}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {family.roles.map((role) => (
                          <Badge key={role} variant="secondary">
                            {role}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      <span className="font-medium text-foreground tabular-nums">
                        {family.activeTokens}
                      </span>{" "}
                      {t("active / {total} total", { total: family.tokenCount })}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      <span title={formatDate(family.createdAt)}>
                        {formatRelative(family.createdAt)}
                      </span>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(family.expiresAt)}
                    </TableCell>
                    <TableCell>
                      {family.revoked ? (
                        <Badge variant="destructive">
                          <ShieldOff className="size-3" />
                          {t("Revoked")}
                        </Badge>
                      ) : family.activeTokens > 0 ? (
                        <Badge variant="success">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                          {t("Active")}
                        </Badge>
                      ) : (
                        <Badge variant="muted">{t("Inactive")}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                        disabled={family.revoked || family.activeTokens === 0}
                        onClick={() => setSelected(family)}
                      >
                        <ShieldOff />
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
        title={t("Revoke refresh family?")}
        description={
          selected
            ? t("Every token in family {id} for {subject} will be invalidated, and linked sessions will be signed out.", { id: shortId(selected.familyId, 10), subject: selected.subject })
            : ""
        }
        confirmLabel={t("Revoke family")}
        loading={revoking}
        onConfirm={confirmRevoke}
      />
    </>
  );
}
