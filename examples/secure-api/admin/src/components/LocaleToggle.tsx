import { Languages } from "lucide-react";

import { useI18n } from "../lib/i18n";
import { cn } from "../lib/utils";

export function LocaleToggle({
  className,
  tone = "default",
}: {
  className?: string;
  tone?: "default" | "dark";
}) {
  const { locale, toggleLocale, t } = useI18n();
  const label = t("Switch language");
  return (
    <button
      type="button"
      onClick={toggleLocale}
      aria-label={`${label}: ${locale === "en" ? t("Turkish") : t("English")}`}
      title={`${label}: ${locale === "en" ? t("Turkish") : t("English")}`}
      className={cn(
        "inline-flex h-9 items-center justify-center gap-1 rounded-lg border px-2 font-mono text-[10px] font-semibold uppercase tracking-wider transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        tone === "dark"
          ? "border-white/15 bg-white/5 text-white/80 hover:bg-white/10 hover:text-white"
          : "border-border bg-card text-muted-foreground card-shadow hover:bg-accent hover:text-foreground",
        className,
      )}
    >
      <Languages className="size-3.5" />
      {locale === "en" ? "TR" : "EN"}
    </button>
  );
}
