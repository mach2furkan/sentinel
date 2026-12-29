// Pure helpers behind sessions, appearance, grouped alerts, the installation check and the help page.

/** A name people recognise for the program and system a User-Agent describes. */
export function clientName(agent: string): string {
  if (!agent) return "Bilinmeyen istemci";
  // Order matters: Edge and Opera also name Chrome, and Chrome also names Safari.
  const browser = [
    ["Edg/", "Edge"],
    ["OPR/", "Opera"],
    ["Firefox/", "Firefox"],
    ["Chrome/", "Chrome"],
    ["Safari/", "Safari"],
  ].find(([mark]) => agent.includes(mark))?.[1];
  const system = [
    ["iPhone", "iPhone"],
    ["iPad", "iPad"],
    ["Android", "Android"],
    ["Windows", "Windows"],
    ["Mac OS X", "macOS"],
    ["Linux", "Linux"],
  ].find(([mark]) => agent.includes(mark))?.[1];
  return browser ? [browser, system].filter(Boolean).join(" · ") : agent.slice(0, 60);
}

// Appearance ------------------------------------------------------------------------------------

export interface Appearance {
  size: number;
  contrast: boolean;
  calm: boolean;
}

export const APPEARANCE_KEY = "sentinel.appearance";
export const SIZES = [90, 100, 110, 125];
export const DEFAULT_APPEARANCE: Appearance = { size: 100, contrast: false, calm: false };

/** The stored choice; anything unreadable or unknown falls back to the default. */
export function readAppearance(stored: string | null): Appearance {
  try {
    const value = JSON.parse(stored ?? "") as Partial<Appearance> | null;
    return {
      size: SIZES.includes(Number(value?.size)) ? Number(value?.size) : 100,
      contrast: value?.contrast === true,
      calm: value?.calm === true,
    };
  } catch {
    return DEFAULT_APPEARANCE;
  }
}

export function applyAppearance(value: Appearance, root: HTMLElement = document.documentElement) {
  root.style.setProperty("--zoom", String(value.size / 100));
  root.toggleAttribute("data-contrast", value.contrast);
  root.toggleAttribute("data-calm", value.calm);
}

// Bulk changes ------------------------------------------------------------------------------------

/** The server takes at most so many alerts in one request. */
export const BULK_LIMIT = 200;

export function chunks<T>(items: T[], size = BULK_LIMIT): T[][] {
  return Array.from({ length: Math.ceil(items.length / size) }, (_, index) => items.slice(index * size, (index + 1) * size));
}

// Installation check ----------------------------------------------------------------------------------

export type CheckState = "ok" | "warn" | "fail";

export const CHECK_TONE: Record<CheckState, string> = { ok: "good", warn: "medium", fail: "critical" };
export const CHECK_LABEL: Record<CheckState, string> = { ok: "Tamam", warn: "Önerilir", fail: "Gerekli" };

/** Items in the order of their group, open points first within each. */
export function byGroup<T extends { group: string; state: CheckState }>(items: T[]): [string, T[]][] {
  const order: Record<CheckState, number> = { fail: 0, warn: 1, ok: 2 };
  const groups = new Map<string, T[]>();
  for (const item of items) groups.set(item.group, [...(groups.get(item.group) ?? []), item]);
  return [...groups].map(([name, rows]) => [name, rows.sort((a, b) => order[a.state] - order[b.state])]);
}

// Help ------------------------------------------------------------------------------------------------

export interface Topic {
  title: string;
  text: string;
  to?: string;
  link?: string;
}

/** Topics that contain every word of the text, in the title or the explanation. */
export function searchTopics(topics: Topic[], text: string): Topic[] {
  const words = text.toLocaleLowerCase("tr-TR").split(/\s+/).filter(Boolean);
  return topics.filter((topic) => {
    const content = `${topic.title} ${topic.text}`.toLocaleLowerCase("tr-TR");
    return words.every((word) => content.includes(word));
  });
}
