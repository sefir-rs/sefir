import type { ReactElement } from "react";

import { humanAction } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { BadgeProps } from "./ui/badge";
import { Badge } from "./ui/badge";

export const ACTION_OPTIONS = [
  "authentication_succeeded",
  "authentication_failed",
  "csrf_failed",
  "login_succeeded",
  "login_failed",
  "logout",
  "mfa_enrolled",
  "mfa_challenge_issued",
  "mfa_verified",
  "mfa_failed",
  "refresh_rotated",
  "refresh_reuse_detected",
  "refresh_rejected",
  "session_revoked",
  "refresh_family_revoked",
  "api_key_created",
  "api_key_revoked",
  "reauthenticated",
  "reauthentication_failed",
] as const;

export function ActionBadge({ action }: { action: string }) {
  return (
    <Badge variant="outline" className="bg-card font-medium text-foreground/85">
      {humanAction(action)}
    </Badge>
  );
}

export function OutcomeBadge({ outcome }: { outcome: string }): ReactElement {
  const { t } = useI18n();
  let variant: NonNullable<BadgeProps["variant"]> = "muted";
  let label = humanAction(outcome);
  if (outcome === "success") {
    variant = "success";
    label = t("Success");
  } else if (outcome === "failure") {
    variant = "destructive";
    label = t("Failure");
  } else if (outcome === "denied") {
    variant = "warning";
    label = t("Denied");
  }
  return <Badge variant={variant}>{label}</Badge>;
}
