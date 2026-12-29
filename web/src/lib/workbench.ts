/** Pure helpers of the investigation workbench. */
import type { Severity } from "./api";

export const WEEKDAYS = ["Pzt", "Sal", "Çar", "Per", "Cum", "Cmt", "Paz"];

const TAG = /^[a-z0-9çğıöşü._-]{1,32}$/;
export const MAX_TAGS = 10;

/** The tag as the server stores it, or null when it cannot be a tag. */
export function normalizeTag(value: string): string | null {
  const tag = value.trim().replaceAll("İ", "i").toLowerCase();
  return TAG.test(tag) ? tag : null;
}

/** Tags in use that a host does not carry yet and that contain what was typed. */
export function suggestTags(known: string[], current: string[], typed: string): string[] {
  const needle = typed.trim().replaceAll("İ", "i").toLowerCase();
  return known.filter((tag) => !current.includes(tag) && tag.includes(needle)).slice(0, 12);
}

/** How strongly a heat map cell is shaded, in percent. A cell with any event stays visible. */
export function heatShade(count: number, max: number): number {
  if (count <= 0 || max <= 0) return 0;
  return Math.round(12 + 88 * Math.min(1, count / max));
}

export const hourRange = (hour: number) =>
  `${String(hour).padStart(2, "0")}:00-${String((hour + 1) % 24).padStart(2, "0")}:00`;

export const shortHash = (hash: string | null) => (hash ? `${hash.slice(0, 12)}…` : "-");

export type TraceMode = "user" | "address";

/** What a deep link to the trace page asks for. */
export function traceTarget(search: string): { mode: TraceMode; value: string } {
  const params = new URLSearchParams(search);
  const ip = params.get("ip")?.trim();
  if (params.has("ip") && !params.get("user")) return { mode: "address", value: ip ?? "" };
  return { mode: "user", value: params.get("user")?.trim() ?? "" };
}

interface Filterable {
  id: number;
  title: string;
  hostname: string | null;
  severity: Severity;
  rule_key: string;
}

/** Alerts that can still be added to a case and match what was typed. */
export function pickableAlerts<T extends Filterable>(alerts: T[], linked: number[], typed: string): T[] {
  const needle = typed.trim().toLocaleLowerCase("tr-TR");
  const taken = new Set(linked);
  return alerts.filter(
    (alert) =>
      !taken.has(alert.id) &&
      `${alert.title} ${alert.hostname ?? ""} ${alert.rule_key}`.toLocaleLowerCase("tr-TR").includes(needle),
  );
}

export const CASE_STATUS_LABEL = { open: "Açık", investigating: "İnceleniyor", closed: "Kapatıldı" } as const;
export const CASE_STATUS_TONE = { open: "critical", investigating: "medium", closed: "good" } as const;
