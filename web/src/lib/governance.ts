// Pure helpers behind automation, response targets, compliance and the keyboard shortcuts.

export type Resolution = "true_positive" | "false_positive" | "expected" | "test";

/** What an alert turned out to be, as chosen when it is closed. */
export const RESOLUTION_LABEL: Record<Resolution, string> = {
  true_positive: "Gerçek tehdit",
  false_positive: "Yanlış alarm",
  expected: "Beklenen etkinlik",
  test: "Deneme",
};

export type IndicatorKind = "ip" | "process" | "user" | "sha256";

export const INDICATOR_LABEL: Record<IndicatorKind, string> = {
  ip: "IP adresi veya ağ",
  process: "Süreç adı",
  user: "Hesap",
  sha256: "Dosya özeti (SHA-256)",
};

export const SCAN_SOURCE_LABEL: Record<string, string> = {
  connection: "Etkin bağlantı",
  process: "Çalışan süreç",
  session: "Açık oturum",
  history: "Süreç geçmişi",
  event: "Olay kaydı",
};

export const DAY_SHORT = ["Pzt", "Sal", "Çar", "Per", "Cum", "Cmt", "Paz"];

/** Minutes since midnight as a clock time and back, for time fields. */
export const minuteToClock = (minute: number) =>
  `${String(Math.floor(minute / 60) % 24).padStart(2, "0")}:${String(minute % 60).padStart(2, "0")}`;

export function clockToMinute(clock: string): number {
  const [hours, minutes] = clock.split(":").map(Number);
  return hours * 60 + minutes;
}

/** A target or a length given in minutes, in the largest whole units: "15 dk", "1 sa 30 dk", "7 gün". */
export function minutesText(minutes: number | null | undefined): string {
  if (minutes === null || minutes === undefined) return "-";
  const whole = Math.round(minutes);
  const parts: [number, string][] = [
    [Math.floor(whole / 1440), "gün"],
    [Math.floor((whole % 1440) / 60), "sa"],
    [whole % 60, "dk"],
  ];
  const used = parts.filter(([amount]) => amount > 0).slice(0, 2);
  return used.length ? used.map(([amount, unit]) => `${amount} ${unit}`).join(" ") : "0 dk";
}

/** Weekdays (1 is Monday) in words. */
export function daysText(days: number[]): string {
  const key = [...days].sort((a, b) => a - b).join("");
  if (key === "1234567") return "Her gün";
  if (key === "12345") return "Hafta içi";
  if (key === "67") return "Hafta sonu";
  return [...key].map((day) => DAY_SHORT[Number(day) - 1]).join(", ");
}

export interface PlanTime {
  days: number[];
  start_minute: number;
  duration_minutes: number;
  utc_offset: number;
}

/** When a maintenance plan runs, with a note when its zone is not the one of the reader. */
export function planText(plan: PlanTime, localOffset: number): string {
  const end = plan.start_minute + plan.duration_minutes;
  const text = `${daysText(plan.days)} ${minuteToClock(plan.start_minute)}-${minuteToClock(end % 1440)}`;
  const next = end > 1440 ? " (ertesi gün)" : "";
  const same = zoneName ? zoneName === Intl.DateTimeFormat().resolvedOptions().timeZone : plan.utc_offset === localOffset;
  return `${text}${next}${same ? "" : ` · ${zoneText(plan.utc_offset)}`}`;
}

let zoneName = "";

/** Remembers the time zone the installation works in; without one, times carry a fixed distance to UTC. */
export function setZoneName(name: string) {
  zoneName = name;
}

export function zoneText(offset: number): string {
  if (zoneName) return zoneName;
  const size = Math.abs(offset);
  return `UTC${offset < 0 ? "-" : "+"}${Math.floor(size / 60)}${size % 60 ? `:${String(size % 60).padStart(2, "0")}` : ""}`;
}

/** The colour of a share of met targets or passed checks. */
export function shareTone(share: number | null | undefined): "good" | "medium" | "critical" | "info" {
  if (share === null || share === undefined) return "info";
  return share >= 90 ? "good" : share >= 60 ? "medium" : "critical";
}

/** A change against the period before. Fewer alerts and shorter times are the better direction. */
export function changeText(change: number | null | undefined): { text: string; tone: "good" | "medium" | "info" } {
  if (change === null || change === undefined) return { text: "Karşılaştırma yok", tone: "info" };
  if (change === 0) return { text: "Önceki dönemle aynı", tone: "info" };
  return { text: `Önceki döneme göre %${Math.abs(change)} ${change > 0 ? "fazla" : "az"}`, tone: change > 0 ? "medium" : "good" };
}

/** Pages reached by pressing g and then a letter. */
export const SHORTCUTS: { key: string; to: string; title: string }[] = [
  { key: "g", to: "/", title: "Genel Bakış" },
  { key: "u", to: "/alerts", title: "Uyarılar" },
  { key: "b", to: "/hosts", title: "Bilgisayarlar" },
  { key: "o", to: "/events", title: "Olay Kayıtları" },
  { key: "l", to: "/events/search", title: "Akıllı Arama" },
  { key: "c", to: "/live", title: "Canlı Akış" },
  { key: "d", to: "/wall", title: "Canlı Duvar" },
  { key: "v", to: "/cases", title: "Vakalar" },
  { key: "t", to: "/hunt", title: "Tehdit Avı" },
  { key: "k", to: "/rules", title: "Tespit Kuralları" },
  { key: "m", to: "/automation", title: "Otomasyon" },
  { key: "r", to: "/estate", title: "Varlıklar" },
  { key: "s", to: "/sla", title: "Müdahale Hedefleri" },
  { key: "y", to: "/executive", title: "Yönetici Özeti" },
  { key: "n", to: "/readiness", title: "Kurulum Denetimi" },
  { key: "a", to: "/settings", title: "Ayarlar" },
  { key: "h", to: "/help", title: "Yardım" },
];

export const SEQUENCE_MS = 1200;

export type ShortcutAction = { type: "go"; to: string } | { type: "help" } | { type: "wait"; since: number } | null;

/** What a key means, given when g was pressed before it. */
export function shortcutFor(key: string, waitingSince: number | null, now: number): ShortcutAction {
  if (waitingSince !== null && now - waitingSince <= SEQUENCE_MS) {
    const found = SHORTCUTS.find((item) => item.key === key.toLowerCase());
    return found ? { type: "go", to: found.to } : null;
  }
  if (key === "?") return { type: "help" };
  return key.toLowerCase() === "g" ? { type: "wait", since: now } : null;
}
