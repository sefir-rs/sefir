import { RefreshCw, Search, ShieldCheck, ShieldOff, Users } from "lucide-react";
import * as React from "react";

import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardContent } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Skeleton } from "../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { fetchUsers } from "../lib/api";
import { initials } from "../lib/format";
import { useRequest } from "../lib/use-request";

export function UsersPage() {
  const users = useRequest(fetchUsers);
  const [search, setSearch] = React.useState("");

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

  return (
    <>
      <PageHeader
        title="Users"
        description="Demo accounts, assigned roles, and second-factor enrollment."
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={users.reload}
            disabled={users.loading}
          >
            <RefreshCw className={users.loading ? "animate-spin" : ""} />
            Refresh
          </Button>
        }
      />

      <Card>
        <CardContent className="p-0">
          <div className="flex flex-col gap-3 border-b px-5 py-4 sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <div className="relative w-full sm:max-w-xs">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search users or roles…"
                aria-label="Search users"
                className="pl-9"
              />
            </div>
            <p className="text-xs text-muted-foreground">
              {filtered.length} of {users.data?.length ?? 0} accounts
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
              title={query ? "No matching users" : "No users yet"}
              description={
                query
                  ? "Try a different username, subject, or role."
                  : "Accounts will appear here once they are created."
              }
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>User</TableHead>
                  <TableHead>Roles</TableHead>
                  <TableHead>MFA</TableHead>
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
                          Enrolled
                        </Badge>
                      ) : (
                        <Badge variant="muted">
                          <ShieldOff className="size-3" />
                          Not enrolled
                        </Badge>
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
