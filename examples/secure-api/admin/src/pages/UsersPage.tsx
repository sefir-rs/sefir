import { Pencil, Plus, RefreshCw, Search, ShieldCheck, ShieldOff, Trash2, Users } from "lucide-react";
import * as React from "react";

import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { useReauth } from "../components/ReauthProvider";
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
  createUser,
  deleteUser,
  errorMessage,
  fetchUsers,
  updateUser,
} from "../lib/api";
import { initials } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { cn } from "../lib/utils";
import { useRequest } from "../lib/use-request";
import type { AdminUser } from "../types";

const ROLE_OPTIONS = [
  { value: "member", label: "Member", description: "Own and manage personal todos." },
  { value: "viewer", label: "Viewer", description: "Read-only access to granted scopes." },
  { value: "admin", label: "Admin", description: "Full access including admin APIs." },
];

function UserFormDialog({
  open,
  onOpenChange,
  editing,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: AdminUser | null;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [roles, setRoles] = React.useState<string[]>([]);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const reauth = useReauth();

  React.useEffect(() => {
    if (open) {
      setUsername(editing?.username ?? "");
      setPassword("");
      setRoles(editing?.roles ?? ["member"]);
      setError(null);
      setSubmitting(false);
    }
  }, [open, editing]);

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
    const normalizedUsername = username.trim().toLowerCase();
    if (!editing && !/^[a-z0-9_.-]{1,32}$/.test(normalizedUsername)) {
      setError(t("Use 1–32 lowercase letters, digits, '.', '_' or '-'."));
      return;
    }
    if ((!editing || password) && password.length < 8) {
      setError(t("Password must be at least 8 characters."));
      return;
    }
    if (roles.length === 0) {
      setError(t("Select at least one role."));
      return;
    }
    setSubmitting(true);
    try {
      if (editing) {
        await reauth.run(() =>
          updateUser(editing.username, {
            roles,
            password: password ? password : undefined,
          }),
        );
      } else {
        await reauth.run(() =>
          createUser({
            username: normalizedUsername,
            password,
            roles,
          }),
        );
      }
      onOpenChange(false);
      onSaved();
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
          <DialogTitle>{editing ? t("Edit user") : t("Create user")}</DialogTitle>
          <DialogDescription>
            {editing
              ? t("Update roles or set a new password. Sensitive changes require recent re-authentication.")
              : t("Create a local demo account. Passwords are hashed with Argon2id.")}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          {error ? (
            <Alert variant="destructive">
              <span>{error}</span>
            </Alert>
          ) : null}
          {!editing ? (
            <div className="space-y-2">
              <Label htmlFor="user-username">{t("Username")}</Label>
              <Input
                id="user-username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="ops-user"
                autoFocus
                disabled={submitting}
              />
            </div>
          ) : null}
          <div className="space-y-2">
            <Label htmlFor="user-password">
              {editing ? t("New password (optional)") : t("Password")}
            </Label>
            <Input
              id="user-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={submitting}
            />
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
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={submitting}
              onClick={() => onOpenChange(false)}
            >
              {t("Cancel")}
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? t("Saving…") : editing ? t("Save changes") : t("Create user")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function UsersPage() {
  const { t } = useI18n();
  const users = useRequest(fetchUsers);
  const [search, setSearch] = React.useState("");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AdminUser | null>(null);
  const [deleting, setDeleting] = React.useState<AdminUser | null>(null);
  const [removing, setRemoving] = React.useState(false);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const reauth = useReauth();

  const query = search.trim().toLowerCase();
  const filtered = (users.data ?? []).filter((user) => {
    if (!query) {
      return true;
    }
    return (
      user.username.toLowerCase().includes(query) ||
      user.subject.toLowerCase().includes(query) ||
      user.roles.some((role) => role.toLowerCase().includes(query))
    );
  });

  const openCreate = () => {
    setEditing(null);
    setActionError(null);
    setFormOpen(true);
  };

  const openEdit = (user: AdminUser) => {
    setEditing(user);
    setActionError(null);
    setFormOpen(true);
  };

  const confirmDelete = async () => {
    if (!deleting || removing) {
      return;
    }
    setActionError(null);
    setRemoving(true);
    try {
      await reauth.run(() => deleteUser(deleting.username));
      setDeleting(null);
      users.reload();
    } catch (caught) {
      setActionError(errorMessage(caught));
      setDeleting(null);
    } finally {
      setRemoving(false);
    }
  };

  return (
    <>
      <PageHeader
        title={t("Users")}
        description={t("Demo accounts, assigned roles, and second-factor enrollment.")}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={users.reload}
              disabled={users.loading}
            >
              <RefreshCw className={users.loading ? "animate-spin" : ""} />
              {t("Refresh")}
            </Button>
            <Button size="sm" onClick={openCreate}>
              <Plus />
              {t("Create user")}
            </Button>
          </>
        }
      />

      {actionError ? (
        <Alert variant="destructive" className="mb-4">
          <span>{actionError}</span>
        </Alert>
      ) : null}

      <Card>
        <CardContent className="p-0">
          <div className="flex flex-col gap-3 border-b px-5 py-4 sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <div className="relative w-full sm:max-w-xs">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder={t("Search users or roles…")}
                aria-label={t("Search users")}
                className="pl-9"
              />
            </div>
            <p className="text-xs text-muted-foreground">
              {t("{shown} of {total} accounts", { shown: filtered.length, total: users.data?.length ?? 0 })}
            </p>
          </div>

          {users.error ? (
            <div className="px-6 py-10 text-center text-sm text-destructive">{users.error}</div>
          ) : users.loading && !users.data ? (
            <div className="divide-y">
              {Array.from({ length: 4 }).map((_, index) => (
                <div key={index} className="flex items-center gap-4 px-6 py-4">
                  <Skeleton className="h-9 w-9 rounded-full" />
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-32" />
                    <Skeleton className="h-3 w-24" />
                  </div>
                  <Skeleton className="h-5 w-16 rounded-md" />
                  <Skeleton className="h-5 w-20 rounded-md" />
                </div>
              ))}
            </div>
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<Users />}
              title={query ? t("No matching users") : t("No users yet")}
              description={
                query
                  ? t("Try a different username, subject, or role.")
                  : t("Create an account to get started.")
              }
              action={
                query ? undefined : (
                  <Button size="sm" onClick={openCreate}>
                    <Plus />
                    {t("Create user")}
                  </Button>
                )
              }
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("User")}</TableHead>
                  <TableHead>{t("Roles")}</TableHead>
                  <TableHead>{t("MFA")}</TableHead>
                  <TableHead className="text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((user) => (
                  <TableRow key={user.username}>
                    <TableCell>
                      <div className="flex items-center gap-3">
                        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-primary/10 text-xs font-semibold text-primary ring-1 ring-inset ring-primary/15">
                          {initials(user.subject)}
                        </div>
                        <div className="min-w-0">
                          <p className="font-medium leading-tight text-foreground">
                            {user.username}
                          </p>
                          <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                            {user.subject}
                          </p>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {user.roles.map((role) => (
                          <Badge key={role} variant="secondary">
                            {role}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      {user.mfaEnrolled ? (
                        <Badge variant="success">
                          <ShieldCheck className="size-3" />
                          {t("Enrolled")}
                        </Badge>
                      ) : (
                        <Badge variant="muted">
                          <ShieldOff className="size-3" />
                          {t("Not enrolled")}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1.5">
                        <Button variant="ghost" size="sm" onClick={() => openEdit(user)}>
                          <Pencil />
                          {t("Edit")}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                          onClick={() => setDeleting(user)}
                          disabled={user.username === "admin"}
                          title={
                            user.username === "admin"
                              ? t("The bootstrap admin cannot be deleted from the demo UI.")
                              : undefined
                          }
                        >
                          <Trash2 />
                          {t("Delete")}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <UserFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        editing={editing}
        onSaved={users.reload}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => (!open ? setDeleting(null) : undefined)}
        title={t("Delete user?")}
        description={
          deleting
            ? t("Delete {username} and revoke their sessions and MFA enrollment? This cannot be undone.", { username: deleting.username })
            : ""
        }
        confirmLabel={t("Delete user")}
        loading={removing}
        onConfirm={confirmDelete}
      />
    </>
  );
}
