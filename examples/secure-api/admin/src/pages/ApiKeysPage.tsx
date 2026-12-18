import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldOff,
} from "lucide-react";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../components/ui/dialog";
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
import {
  createApiKey,
  errorMessage,
  fetchApiKeys,
  revokeApiKey,
} from "../lib/api";
import { copyToClipboard, formatDate, formatRelative, shortId } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { cn } from "../lib/utils";
import { useRequest } from "../lib/use-request";
import type { AdminApiKey, CreatedApiKey } from "../types";

const ROLE_OPTIONS = [
  { value: "viewer", label: "Viewer", description: "Read-only access to granted scopes." },
  { value: "member", label: "Member", description: "Own todos and read/write access." },
  { value: "admin", label: "Admin", description: "Full access including admin APIs." },
];

const EXPIRY_OPTIONS = [
  { value: "never", label: "Never expires" },
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "365", label: "1 year" },
];

function CreateApiKeyDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (created: CreatedApiKey) => void;
}) {
  const { t } = useI18n();
  const [subject, setSubject] = React.useState("");
  const [roles, setRoles] = React.useState<string[]>([]);
  const [scopes, setScopes] = React.useState("");
  const [expiry, setExpiry] = React.useState("90");
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const reauth = useReauth();

  React.useEffect(() => {
    if (open) {
      setSubject("");
      setRoles([]);
      setScopes("");
      setExpiry("90");
      setError(null);
      setSubmitting(false);
    }
  }, [open]);

  const toggleRole = (role: string) => {
    setRoles((current) =>
      current.includes(role) ? current.filter((item) => item !== role) : [...current, role],
    );
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (submitting) {
      return;
    }
    setError(null);
    if (!subject.trim()) {
      setError(t("Enter a subject for the key, for example service-reports."));
      return;
    }
    if (roles.length === 0) {
      setError(t("Select at least one role."));
      return;
    }
    setSubmitting(true);
    try {
      const parsedScopes = scopes
        .split(",")
        .map((scope) => scope.trim())
        .filter(Boolean);
      const created = await reauth.run(() =>
        createApiKey({
          subject: subject.trim(),
          roles,
          scopes: parsedScopes,
          expiresInDays: expiry === "never" ? null : Number(expiry),
        }),
      );
      onOpenChange(false);
      onCreated(created);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(next) => (!submitting ? onOpenChange(next) : undefined)}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("Create API key")}</DialogTitle>
          <DialogDescription>
            {t("The raw key is shown once after creation and stored only as a SHA-256 hash.")}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          {error ? (
            <Alert variant="destructive">
              <span>{error}</span>
            </Alert>
          ) : null}

          <div className="space-y-2">
            <Label htmlFor="key-subject">{t("Subject")}</Label>
            <Input
              id="key-subject"
              value={subject}
              onChange={(event) => setSubject(event.target.value)}
              placeholder="service-reports"
              autoFocus
              disabled={submitting}
            />
            <p className="text-xs text-muted-foreground">
              {t("A service name or user subject this key acts as.")}
            </p>
          </div>

          <fieldset className="space-y-2">
            <legend className="text-sm font-medium leading-none">{t("Roles")}</legend>
            <div className="grid gap-2 sm:grid-cols-3">
              {ROLE_OPTIONS.map((option) => {
                const checked = roles.includes(option.value);
                return (
                  <label
                    key={option.value}
                    className={cn(
                      "flex cursor-pointer flex-col gap-1 rounded-lg border px-3 py-2 transition-colors",
                      checked
                        ? "border-primary/50 bg-primary/6 ring-1 ring-primary/25"
                        : "hover:bg-muted/50",
                    )}
                  >
                    <span className="flex items-center gap-2 text-sm font-medium">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleRole(option.value)}
                        disabled={submitting}
                        className="size-3.5 accent-[var(--primary)]"
                      />
                      {t(option.label)}
                    </span>
                    <span className="text-[11px] leading-snug text-muted-foreground">
                      {t(option.description)}
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="key-scopes">{t("Scopes")}</Label>
              <Input
                id="key-scopes"
                value={scopes}
                onChange={(event) => setScopes(event.target.value)}
                placeholder="todos:read, todos:write"
                disabled={submitting}
              />
              <p className="text-xs text-muted-foreground">{t("Optional, comma-separated.")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="key-expiry">{t("Expiry")}</Label>
              <select
                id="key-expiry"
                value={expiry}
                onChange={(event) => setExpiry(event.target.value)}
                disabled={submitting}
                className="flex h-9 w-full rounded-lg border border-input bg-card px-3 text-sm text-foreground shadow-sm focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/25"
              >
                {EXPIRY_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {t(option.label)}
                  </option>
                ))}
              </select>
              <p className="text-xs text-muted-foreground">{t("Between 1 and 3650 days.")}</p>
            </div>
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              disabled={submitting}
              onClick={() => onOpenChange(false)}
            >
              {t("Cancel")}
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? <Loader2 className="animate-spin" /> : <KeyRound />}
              {submitting ? t("Creating…") : t("Create key")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ApiKeysPage() {
  const { t } = useI18n();
  const keys = useRequest(fetchApiKeys);
  const { toast } = useToast();
  const reauth = useReauth();
  const [createOpen, setCreateOpen] = React.useState(false);
  const [created, setCreated] = React.useState<CreatedApiKey | null>(null);
  const [revealOpen, setRevealOpen] = React.useState(false);
  const [copied, setCopied] = React.useState<"key" | "id" | null>(null);
  const [selected, setSelected] = React.useState<AdminApiKey | null>(null);
  const [revoking, setRevoking] = React.useState(false);

  const copy = async (value: string, marker: "key" | "id") => {
    try {
      await copyToClipboard(value);
      setCopied(marker);
      window.setTimeout(() => setCopied((current) => (current === marker ? null : current)), 1600);
    } catch {
      toast({ title: t("Copy failed"), tone: "error" });
    }
  };

  const handleCreated = (result: CreatedApiKey) => {
    setCreated(result);
    setRevealOpen(true);
    keys.reload();
  };

  const closeReveal = (open: boolean) => {
    setRevealOpen(open);
    if (!open) {
      setCreated(null);
      setCopied(null);
    }
  };

  const confirmRevoke = async () => {
    if (!selected) {
      return;
    }
    setRevoking(true);
    try {
      await reauth.run(() => revokeApiKey(selected.id));
      toast({
        title: t("API key revoked"),
        description: t("Key {id} can no longer authenticate.", { id: shortId(selected.id, 8) }),
        tone: "success",
      });
      setSelected(null);
      keys.reload();
    } catch (caught) {
      toast({ title: t("Could not revoke key"), description: errorMessage(caught), tone: "error" });
      setSelected(null);
    } finally {
      setRevoking(false);
    }
  };

  const list = keys.data ?? [];

  return (
    <>
      <PageHeader
        title={t("API keys")}
        description={t("Hashed service credentials with roles, scopes, and optional expiry.")}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={keys.reload} disabled={keys.loading}>
              <RefreshCw className={keys.loading ? "animate-spin" : ""} />
              {t("Refresh")}
            </Button>
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus />
              {t("Create API key")}
            </Button>
          </>
        }
      />

      <Card>
        <CardContent className="p-0">
          {keys.error ? (
            <div className="px-6 py-10 text-center text-sm text-destructive">{keys.error}</div>
          ) : keys.loading && !keys.data ? (
            <div className="divide-y">
              {Array.from({ length: 3 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-6 py-4">
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-40" />
                    <Skeleton className="h-3 w-28" />
                  </div>
                  <Skeleton className="h-5 w-16 rounded-md" />
                  <Skeleton className="h-8 w-20 rounded-md" />
                </div>
              ))}
            </div>
          ) : list.length === 0 ? (
            <EmptyState
              icon={<KeyRound />}
              title={t("No API keys yet")}
              description={t("Create a scoped API key for a service or integration. The raw key is shown once.")}
              action={
                <Button size="sm" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  {t("Create API key")}
                </Button>
              }
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Key")}</TableHead>
                  <TableHead>{t("Subject")}</TableHead>
                  <TableHead>{t("Roles")}</TableHead>
                  <TableHead>{t("Scopes")}</TableHead>
                  <TableHead>{t("Created")}</TableHead>
                  <TableHead>{t("Expires")}</TableHead>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead className="text-right">{t("Action")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((key) => (
                  <TableRow key={key.id}>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-xs text-foreground" title={key.id}>
                          {shortId(key.id, 12)}
                        </span>
                        <button
                          type="button"
                          onClick={() => copy(key.id, "id")}
                          className="inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          aria-label={t("Copy key id")}
                          title={t("Copy key id")}
                        >
                          {copied === "id" ? (
                            <Check className="size-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="size-3.5" />
                          )}
                        </button>
                      </div>
                    </TableCell>
                    <TableCell className="font-medium">{key.subject}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {key.roles.map((role) => (
                          <Badge key={role} variant="secondary">
                            {role}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      {key.scopes.length === 0 ? (
                        <span className="text-xs text-muted-foreground">—</span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {key.scopes.map((scope) => (
                            <Badge key={scope} variant="outline" className="font-mono text-[10px]">
                              {scope}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      <span title={formatDate(key.createdAt)}>
                        {formatRelative(key.createdAt)}
                      </span>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(key.expiresAt)}
                    </TableCell>
                    <TableCell>
                      {key.active ? (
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
                        onClick={() => setSelected(key)}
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

      <CreateApiKeyDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={handleCreated}
      />

      <Dialog open={revealOpen} onOpenChange={closeReveal}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("API key created")}</DialogTitle>
            <DialogDescription>
              {created
                ? t("Key {id} for {subject} is ready to use.", { id: shortId(created.record.id, 10), subject: created.record.subject })
                : ""}
            </DialogDescription>
          </DialogHeader>
          {created ? (
            <div className="mt-5 space-y-4">
              <Alert variant="warning">
                <AlertTriangle />
                <span>
                  {t("Copy this key now. It will not be shown again and cannot be recovered from the stored hash.")}
                </span>
              </Alert>
              <div className="rounded-xl border bg-muted/50 p-3">
                <div className="flex items-center justify-between gap-2 pb-2">
                  <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                    {t("Raw API key")}
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => copy(created.key, "key")}
                  >
                    {copied === "key" ? <Check /> : <Copy />}
                    {copied === "key" ? t("Copied") : t("Copy")}
                  </Button>
                </div>
                <code className="block break-all rounded-md bg-card px-3 py-2 font-mono text-xs leading-relaxed text-foreground ring-1 ring-inset ring-border">
                  {created.key}
                </code>
              </div>
              <DialogFooter className="mt-4">
                <Button onClick={() => closeReveal(false)}>{t("Done")}</Button>
              </DialogFooter>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={selected !== null}
        onOpenChange={(open) => (!open ? setSelected(null) : undefined)}
        title={t("Revoke API key?")}
        description={
          selected
            ? t("Any client using key {id} ({subject}) will receive 401 responses. This cannot be undone.", { id: shortId(selected.id, 10), subject: selected.subject })
            : ""
        }
        confirmLabel={t("Revoke key")}
        loading={revoking}
        onConfirm={confirmRevoke}
      />
    </>
  );
}
