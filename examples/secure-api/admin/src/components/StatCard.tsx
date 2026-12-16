import type * as React from "react";

import { cn } from "../lib/utils";

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "orange",
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  icon: React.ReactNode;
  tone?: "orange" | "cyan" | "amber" | "violet";
}) {
  const toneClasses: Record<string, string> = {
    orange: "bg-orange-500/12 text-orange-700 dark:text-orange-300",
    cyan: "bg-cyan-500/12 text-cyan-700 dark:text-cyan-300",
    amber: "bg-amber-500/12 text-amber-800 dark:text-amber-300",
    violet: "bg-violet-500/10 text-violet-700 dark:text-violet-300",
  };
  return (
    <div className="card-shadow rounded-xl border bg-card p-5">
      <div className="flex items-start justify-between gap-3">
        <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
          {label}
        </p>
        <span
          className={cn(
            "flex h-9 w-9 items-center justify-center rounded-lg [&_svg]:size-4",
            toneClasses[tone],
          )}
        >
          {icon}
        </span>
      </div>
      <p className="mt-3 text-[28px] font-semibold leading-none tracking-tight tabular-nums text-foreground">
        {value}
      </p>
      {hint ? <p className="mt-2 text-xs leading-relaxed text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
