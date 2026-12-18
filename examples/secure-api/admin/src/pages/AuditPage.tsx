import { FilterX, RefreshCw, ScrollText, Search } from "lucide-react";
import * as React from "react";

import {
  ACTION_OPTIONS,
  ActionBadge,
  OutcomeBadge,
} from "../components/AuditBadges";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { Button } from "../components/ui/button";
import { Card, CardContent } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { fetchAudit } from "../lib/api";
import { formatDateTime, formatRelative } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useRequest } from "../lib/use-request";
import type { AuditFilters } from "../types";

const EMPTY_FILTERS: AuditFilters = { limit: 50 };

export function AuditPage() {
  const { t } = useI18n();
  const [draft, setDraft] = React.useState<AuditFilters>(EMPTY_FILTERS);
  const [applied, setApplied] = React.useState<AuditFilters>(EMPTY_FILTERS);
  const audit = useRequest(() => fetchAudit(applied), [applied]);

  const applyFilters = (event: React.FormEvent) => {
    event.preventDefault();
    setApplied({ ...draft, limit: draft.limit ?? 50 });
  };

  const resetFilters = () => {
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
  };

  const events = audit.data ? [...audit.data].reverse() : [];

  return (
    <>
      <PageHeader
        title={t("Audit log")}
        description={t("Secret-free authentication and admin events for the workspace.")}
        actions={
          <Button variant="outline" size="sm" onClick={audit.reload} disabled={audit.loading}>
            <RefreshCw className={audit.loading ? "animate-spin" : ""} />
            {t("Refresh")}
          </Button>
        }
      />

      <Card className="mb-5">
        <CardContent className="py-4 sm:py-5">
          <form
            onSubmit={applyFilters}
            className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-[1.3fr_0.8fr_1fr_0.6fr_auto] xl:items-end"
          >
            <div className="space-y-1.5">
              <Label htmlFor="audit-action" className="text-xs text-muted-foreground">
                {t("Action")}
              </Label>
              <select
                id="audit-action"
                value={draft.action ?? ""}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, action: event.target.value || undefined }))
                }
                className="flex h-9 w-full rounded-lg border border-input bg-card px-3 text-sm text-foreground shadow-sm focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/25"
              >
                <option value="">{t("All actions")}</option>
                {ACTION_OPTIONS.map((action) => (
                  <option key={action} value={action}>
                    {action}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="audit-outcome" className="text-xs text-muted-foreground">
                {t("Outcome")}
              </Label>
              <select
                id="audit-outcome"
                value={draft.outcome ?? ""}
                onChange={(event) =>
                  setDraft((current) => ({
                    ...current,
                    outcome: event.target.value || undefined,
                  }))
                }
                className="flex h-9 w-full rounded-lg border border-input bg-card px-3 text-sm text-foreground shadow-sm focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/25"
              >
                <option value="">{t("All outcomes")}</option>
                <option value="success">{t("Success")}</option>
                <option value="failure">{t("Failure")}</option>
                <option value="denied">{t("Denied")}</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="audit-subject" className="text-xs text-muted-foreground">
                {t("Subject contains")}
              </Label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="audit-subject"
                  value={draft.subject ?? ""}
                  onChange={(event) =>
                    setDraft((current) => ({
                      ...current,
                      subject: event.target.value || undefined,
                    }))
                  }
                  placeholder="e.g. user-admin"
                  className="pl-9"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="audit-limit" className="text-xs text-muted-foreground">
                {t("Limit")}
              </Label>
              <select
                id="audit-limit"
                value={draft.limit ?? 50}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, limit: Number(event.target.value) }))
                }
                className="flex h-9 w-full rounded-lg border border-input bg-card px-3 text-sm text-foreground shadow-sm focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/25"
              >
                <option value={50}>{t("50 events")}</option>
                <option value={100}>{t("100 events")}</option>
                <option value={200}>{t("200 events")}</option>
              </select>
            </div>

            <div className="flex items-center gap-2 sm:col-span-2 xl:col-span-1">
              <Button type="submit" className="flex-1 xl:flex-none">
                {t("Apply")}
              </Button>
              <Button
                variant="ghost"
                onClick={resetFilters}
                aria-label={t("Clear filters")}
                title={t("Clear filters")}
              >
                <FilterX />
                <span className="xl:sr-only">{t("Reset")}</span>
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-0">
          <div className="flex items-center justify-between border-b px-5 py-3.5 text-xs text-muted-foreground sm:px-6">
            <span>
              {t(events.length === 1 ? "{count} event shown, newest first" : "{count} events shown, newest first", { count: events.length })}
            </span>
            <span className="hidden font-mono text-[10px] uppercase tracking-[0.12em] sm:inline">
              {t("Latest up to {limit}", { limit: applied.limit ?? 50 })}
            </span>
          </div>

          {audit.error ? (
            <div className="px-6 py-10 text-center text-sm text-destructive">{audit.error}</div>
          ) : audit.loading && !audit.data ? (
            <div className="divide-y">
              {Array.from({ length: 6 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-6 py-4">
                  <Skeleton className="h-3 w-24" />
                  <Skeleton className="h-5 w-32 rounded-md" />
                  <Skeleton className="h-5 w-16 rounded-md" />
                  <Skeleton className="h-3 w-20" />
                </div>
              ))}
            </div>
          ) : events.length === 0 ? (
            <EmptyState
              icon={<ScrollText />}
              title={t("No matching audit events")}
              description={t("Try clearing or widening the filters. Sign-ins, MFA steps, token rotations, and admin actions are recorded automatically.")}
              action={
                draft.action || draft.outcome || draft.subject ? (
                  <Button variant="outline" size="sm" onClick={resetFilters}>
                    <FilterX />
                    {t("Clear filters")}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Time")}</TableHead>
                  <TableHead>{t("Action")}</TableHead>
                  <TableHead>{t("Outcome")}</TableHead>
                  <TableHead>{t("Subject")}</TableHead>
                  <TableHead>{t("Method")}</TableHead>
                  <TableHead>{t("Target")}</TableHead>
                  <TableHead>{t("Reason")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((event, index) => (
                  <TableRow key={`${event.at}-${event.action}-${index}`}>
                    <TableCell className="whitespace-nowrap">
                      <p className="text-xs font-medium text-foreground">
                        {formatDateTime(event.at)}
                      </p>
                      <p className="mt-0.5 text-[11px] text-muted-foreground">
                        {formatRelative(event.at)}
                      </p>
                    </TableCell>
                    <TableCell>
                      <ActionBadge action={event.action} />
                    </TableCell>
                    <TableCell>
                      <OutcomeBadge outcome={event.outcome} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-foreground/85">
                      {event.subject ?? <span className="text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                      {event.method ?? "—"}
                    </TableCell>
                    <TableCell className="max-w-[150px] truncate font-mono text-[11px] text-muted-foreground">
                      {event.target ? (
                        <span title={event.target}>{event.target}</span>
                      ) : (
                        "—"
                      )}
                    </TableCell>
                    <TableCell className="max-w-[200px] truncate font-mono text-[11px] text-muted-foreground">
                      {event.reason ? (
                        <span title={event.reason}>{event.reason}</span>
                      ) : (
                        "—"
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </>
  );
}
