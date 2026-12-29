// Helpers of the live and operational views. They hold no state and touch no browser API,
// so they are checked directly by the tests.

export interface LivePoint {
  t: number;
  cpu: number | null;
  mem: number | null;
  recv: number | null;
  sent: number | null;
}

export type LiveMetric = "cpu" | "mem" | "net";

/** Reading of a point for a metric; network is the sum of both directions that were measured. */
export function liveValue(point: LivePoint | undefined, metric: LiveMetric): number | null {
  if (!point) return null;
  if (metric !== "net") return point[metric];
  if (point.recv === null && point.sent === null) return null;
  return (point.recv ?? 0) + (point.sent ?? 0);
}

/** Adds a reading to a series kept in time order and drops what is older than the window. */
export function pushPoint(series: LivePoint[], point: LivePoint, windowMs: number): LivePoint[] {
  const cutoff = point.t - windowMs;
  const kept = series.filter((item) => item.t >= cutoff && item.t < point.t);
  kept.push(point);
  return kept;
}

/**
 * Line through the values of a series for a small chart without axes. Missing readings break the
 * line instead of being drawn as zero.
 */
export function sparkPath(values: (number | null)[], width: number, height: number, max: number): string {
  if (values.length < 2 || max <= 0) return "";
  const step = width / (values.length - 1);
  let path = "";
  let drawing = false;
  values.forEach((value, index) => {
    if (value === null) {
      drawing = false;
      return;
    }
    const y = height - (Math.min(Math.max(value, 0), max) / max) * height;
    path += `${drawing ? "L" : "M"}${(index * step).toFixed(1)},${y.toFixed(1)}`;
    drawing = true;
  });
  return path;
}

export type Tone = "good" | "warn" | "crit" | "none";

/** Colour of an availability cell: full, partly reported, silent, or not expected to report. */
export function availabilityTone(ratio: number | null): Tone {
  if (ratio === null) return "none";
  if (ratio >= 0.999) return "good";
  return ratio <= 0 ? "crit" : "warn";
}

/** Colour of a load reading against the levels the panel uses for its meters. */
export function loadTone(percent: number | null): Tone {
  if (percent === null) return "none";
  return percent >= 90 ? "crit" : percent >= 75 ? "warn" : "good";
}

/** A projected number of days in words; null means the reading is not heading for the limit. */
export function formatDays(days: number | null | undefined): string {
  if (days === null || days === undefined) return "Öngörülmüyor";
  if (days <= 0) return "Aşıldı";
  if (days < 1) return "1 günden az";
  if (days > 365) return "1 yıldan fazla";
  return `${Math.round(days)} gün`;
}

const SEVERITY_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Whether an event of this severity passes a "this level and above" filter. */
export function atLeast(severity: string, minimum: string): boolean {
  return (SEVERITY_RANK[severity] ?? 0) >= (SEVERITY_RANK[minimum] ?? 0);
}

/** Merges newly arrived records into a list kept newest first, without repeats, up to a limit. */
export function mergeNewest<T extends { id: number }>(current: T[], incoming: T[], limit: number): T[] {
  const seen = new Set<number>();
  const merged: T[] = [];
  for (const item of [...incoming].reverse().concat(current)) {
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    merged.push(item);
  }
  return merged.slice(0, limit);
}
