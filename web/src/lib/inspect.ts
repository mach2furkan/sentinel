// Helpers of the event inspection views: the context around one event, saved event searches and the
// computer report. They hold no state and touch no browser API, so they are checked directly by the tests.

export interface SavedSearch {
  name: string;
  host: string;
  category: string;
  severity: string;
  hours: number;
  text: string;
  kind: string;
  user: string;
  address: string;
}

/** The filters of the event list without the name the search is saved under. */
export type SearchState = Omit<SavedSearch, "name">;

export const SAVED_SEARCH_LIMIT = 20;

/** The minutes either side of an event that its context covers. */
export function contextWindow(ts: string, minutes: number): { since: string; until: string } | null {
  const center = new Date(ts).getTime();
  if (Number.isNaN(center)) return null;
  const span = minutes * 60_000;
  return { since: new Date(center - span).toISOString(), until: new Date(center + span).toISOString() };
}

/** How far a record happened before (minus) or after (plus) the focused one, in seconds and minutes. */
export function formatOffset(ms: number): string {
  const total = Math.round(ms / 1000);
  if (total === 0) return "aynı an";
  const sign = total < 0 ? "−" : "+";
  const seconds = Math.abs(total);
  if (seconds < 60) return `${sign}${seconds} sn`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest === 0 ? `${sign}${minutes} dk` : `${sign}${minutes} dk ${rest} sn`;
}

/** Whether an alert was open at some moment inside the window. An alert still open runs until now. */
export function overlapsWindow(
  firstSeen: string,
  resolvedAt: string | null,
  since: string,
  until: string,
  now: number,
): boolean {
  const start = new Date(firstSeen).getTime();
  const end = resolvedAt ? new Date(resolvedAt).getTime() : now;
  const from = new Date(since).getTime();
  const to = new Date(until).getTime();
  if ([start, end, from, to].some(Number.isNaN)) return false;
  return start <= to && end >= from;
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** Reads the saved searches of one user. Entries that are not usable are dropped, not repaired. */
export function parseSaved(raw: string | null): SavedSearch[] {
  if (!raw) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const items: SavedSearch[] = [];
  for (const entry of data) {
    if (items.length >= SAVED_SEARCH_LIMIT) break;
    if (!entry || typeof entry !== "object") continue;
    const item = entry as Record<string, unknown>;
    const name = text(item.name);
    if (!name.trim()) continue;
    items.push({
      name,
      host: text(item.host),
      category: text(item.category),
      severity: text(item.severity),
      hours: typeof item.hours === "number" && Number.isFinite(item.hours) ? item.hours : 24,
      text: text(item.text),
      kind: text(item.kind),
      user: text(item.user),
      address: text(item.address),
    });
  }
  return items;
}

const sameName = (a: string, b: string) => a.trim().toLocaleLowerCase("tr-TR") === b.trim().toLocaleLowerCase("tr-TR");

/** Puts a search first in the list, replacing an earlier one with the same name. */
export function upsertSaved(list: SavedSearch[], item: SavedSearch): SavedSearch[] {
  return [item, ...list.filter((entry) => !sameName(entry.name, item.name))].slice(0, SAVED_SEARCH_LIMIT);
}

export function removeSaved(list: SavedSearch[], name: string): SavedSearch[] {
  return list.filter((entry) => entry.name !== name);
}

/** Average, peak and number of readings of one value over a series; missing readings are not counted. */
export function summarize(points: readonly object[], key: string): { avg: number; max: number; samples: number } | null {
  const values: number[] = [];
  for (const point of points) {
    const value = (point as Record<string, unknown>)[key];
    if (typeof value === "number" && Number.isFinite(value)) values.push(value);
  }
  if (values.length === 0) return null;
  const sum = values.reduce((total, value) => total + value, 0);
  return { avg: sum / values.length, max: Math.max(...values), samples: values.length };
}
