import { getActiveLocale, translate } from "./i18n";

function intlLocale(): string {
  return getActiveLocale() === "tr" ? "tr-TR" : "en-US";
}

function dateTimeFormatter(): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat(intlLocale(), {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function dateFormatter(): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat(intlLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function formatDateTime(unixSeconds?: number | null): string {
  if (unixSeconds === undefined || unixSeconds === null) {
    return "—";
  }
  return dateTimeFormatter().format(new Date(unixSeconds * 1000));
}

export function formatDate(unixSeconds?: number | null): string {
  if (unixSeconds === undefined || unixSeconds === null) {
    return translate(getActiveLocale(), "Never");
  }
  return dateFormatter().format(new Date(unixSeconds * 1000));
}

export function formatRelative(unixSeconds?: number | null): string {
  if (unixSeconds === undefined || unixSeconds === null) {
    return "—";
  }
  const deltaSeconds = unixSeconds - Math.floor(Date.now() / 1000);
  const absolute = Math.abs(deltaSeconds);
  const formatter = new Intl.RelativeTimeFormat(intlLocale(), { numeric: "auto" });
  if (absolute < 60) {
    return formatter.format(deltaSeconds, "second");
  }
  if (absolute < 3600) {
    return formatter.format(Math.round(deltaSeconds / 60), "minute");
  }
  if (absolute < 86400) {
    return formatter.format(Math.round(deltaSeconds / 3600), "hour");
  }
  return formatter.format(Math.round(deltaSeconds / 86400), "day");
}

export function shortId(value: string, length = 10): string {
  if (value.length <= length) {
    return value;
  }
  return `${value.slice(0, length)}…`;
}

export function initials(value: string): string {
  const cleaned = value.replace(/^user-/, "").trim();
  if (cleaned.length === 0) {
    return "?";
  }
  const words = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (words.length === 1) {
    return words[0]!.slice(0, 2).toUpperCase();
  }
  return `${words[0]![0] ?? ""}${words[1]![0] ?? ""}`.toUpperCase();
}

export function humanAction(action: string): string {
  return action
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text);
  }
  // Fallback for non-secure local origins.
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  try {
    document.execCommand("copy");
  } finally {
    textarea.remove();
  }
  return Promise.resolve();
}
