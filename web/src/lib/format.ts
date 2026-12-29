import type { AlertStatus, AuditVerification, Severity } from "./api";

const LOCALE = "tr-TR";

const dateTime = new Intl.DateTimeFormat(LOCALE, {
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const timeOnly = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" });
const timeSeconds = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayTime = new Intl.DateTimeFormat(LOCALE, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const dateOnly = new Intl.DateTimeFormat(LOCALE, { day: "2-digit", month: "long", year: "numeric" });

export const formatDateTime = (value: string | number | null | undefined) =>
  value ? dateTime.format(new Date(value)) : "-";
export const formatTime = (value: number | string) => timeOnly.format(new Date(value));
export const formatTimeSeconds = (value: number | string) => timeSeconds.format(new Date(value));
export const formatDayTime = (value: number | string) => dayTime.format(new Date(value));
export const formatDate = (value: string | number | null | undefined) =>
  value ? dateOnly.format(new Date(value)) : "-";

export function formatRelative(value: string | null | undefined): string {
  if (!value) return "Hiç bağlanmadı";
  const seconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 10) return "Az önce";
  if (seconds < 60) return `${seconds} sn önce`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} dk önce`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} sa önce`;
  return `${Math.floor(seconds / 86400)} gün önce`;
}

export function formatNumber(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "-";
  return value.toLocaleString(LOCALE, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export function formatPercent(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined) return "-";
  return `%${formatNumber(value, digits)}`;
}

const UNITS = ["B", "KB", "MB", "GB", "TB"];

export function formatBytes(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return "-";
  let amount = value;
  let unit = 0;
  while (amount >= 1024 && unit < UNITS.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  return `${formatNumber(amount, unit === 0 || Number.isInteger(amount) ? 0 : digits)} ${UNITS[unit]}`;
}

export const formatRate = (value: number | null | undefined) =>
  value === null || value === undefined ? "-" : `${formatBytes(value)}/sn`;

export function formatUptime(seconds: number | null | undefined): string {
  if (!seconds) return "-";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days) return `${days} gün ${hours} sa`;
  if (hours) return `${hours} sa ${minutes} dk`;
  return `${minutes} dk`;
}

/** A span of time in the largest unit that fits: seconds, minutes, then hours and days. */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "-";
  if (seconds < 60) return `${Math.round(seconds)} sn`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} dk`;
  return formatUptime(seconds);
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Kritik",
  high: "Yüksek",
  medium: "Orta",
  low: "Düşük",
  info: "Bilgi",
};

export const STATUS_LABEL: Record<AlertStatus, string> = {
  open: "Açık",
  acknowledged: "İnceleniyor",
  resolved: "Kapatıldı",
};

export const CATEGORY_LABEL: Record<string, string> = {
  performance: "Performans",
  anomaly: "Anomali",
  process: "Süreç",
  network: "Ağ",
  security: "Güvenlik Denetimi",
  integrity: "Dosya Bütünlüğü",
  usb: "Harici Aygıt",
  log: "Sistem Günlüğü",
  agent: "Ajan",
  session: "Oturum",
  account: "Hesap",
  software: "Yazılım",
  custom: "Özel Kural",
  alert: "Uyarı",
  system: "Sistem",
};

export const categoryLabel = (category: string) => CATEGORY_LABEL[category] ?? category;

export function riskLevel(score: number): { label: string; severity: Severity } {
  if (score >= 75) return { label: "Kritik", severity: "critical" };
  if (score >= 40) return { label: "Yüksek", severity: "high" };
  if (score >= 15) return { label: "Orta", severity: "medium" };
  if (score > 0) return { label: "Düşük", severity: "low" };
  return { label: "Risk yok", severity: "info" };
}

const CHAIN_BREAK: Record<NonNullable<AuditVerification["broken"]>["reason"], string> = {
  content: "yazıldıktan sonra değiştirilmiş",
  link: "kendinden önceki kayda bağlanmıyor; arada bir kayıt silinmiş veya eklenmiş",
  missing: "özet taşımıyor",
};

/** What a verification of the audit log's hash chain found, as a sentence for the operator. */
export function auditVerdict(result: AuditVerification): { ok: boolean; text: string } {
  if (result.broken) {
    return {
      ok: false,
      text: `Kayıt zinciri bozuk: ${result.broken.id} numaralı kayıt ${CHAIN_BREAK[result.broken.reason]}.`,
    };
  }
  const parts = [`Kayıt zinciri sağlam: ${formatNumber(result.verified)} kayıt doğrulandı.`];
  if (result.unchained) {
    parts.push(`Zincirden önce yazılmış ${formatNumber(result.unchained)} kayıt denetlenmedi.`);
  }
  if (result.head) parts.push(`Son özet: ${result.head.slice(0, 16)}`);
  return { ok: true, text: parts.join(" ") };
}
