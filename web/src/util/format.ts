const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

/** Formats a count with thousands separators; an en dash for null/undefined. */
export function formatNumber(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined) return "–";
  return value.toLocaleString(undefined, { maximumFractionDigits: digits });
}

/** Formats a byte count in binary units (1024-based). */
export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return "–";
  let n = Math.abs(value);
  let unit = 0;
  while (n >= 1024 && unit < UNITS.length - 1) {
    n /= 1024;
    unit += 1;
  }
  const scaled = value / 1024 ** unit;
  const digits = unit === 0 ? 0 : scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
  const text = scaled.toLocaleString(undefined, { maximumFractionDigits: digits });
  return `${text} ${UNITS[unit] ?? "B"}`;
}

/** Formats a byte-per-second rate. */
export function formatRate(value: number | null | undefined): string {
  if (value === null || value === undefined) return "–";
  return `${formatBytes(value)}/s`;
}

/** Formats a duration in milliseconds (`12 ms`, `1.4 s`). */
export function formatMs(value: number | null | undefined): string {
  if (value === null || value === undefined) return "–";
  if (value >= 1000) {
    return `${(value / 1000).toLocaleString(undefined, { maximumFractionDigits: 2 })} s`;
  }
  return `${Math.round(value).toLocaleString()} ms`;
}

/** Formats a percentage with at most one decimal. */
export function formatPercent(value: number | null | undefined): string {
  if (value === null || value === undefined) return "–";
  return `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
}

/** Formats a UTC timestamp as `YYYY-MM-DD HH:MM UTC`. */
export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** A compact UTC label for chart axes: `HH:MM`, or `MM-DD` for multi-day spans. */
export function formatAxisTime(iso: string, withDate: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const text = d.toISOString();
  return withDate ? text.slice(5, 10) : text.slice(11, 16);
}

/** Bytes as GiB (the unit the host charts display). */
export function toGiB(value: number): number {
  return value / 1024 ** 3;
}

/** Bytes per second as MiB/s. */
export function toMiB(value: number): number {
  return value / 1024 ** 2;
}
