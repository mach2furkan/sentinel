// Pure helpers behind alert handling, maintenance, local accounts and agent health.
import type { AgentHealthRow, BulkResult, FleetAccount } from "./respondApi";

/** What a collector of the agent gathers, as the panel names it. */
const COLLECTOR_LABEL: Record<string, string> = {
  metrics: "Ölçümler",
  processes: "Süreç ve bağlantılar",
  sessions: "Oturumlar",
  security: "Güvenlik denetimi",
  accounts: "Yerel hesaplar",
  integrity: "Dosya bütünlüğü",
  usb: "Harici aygıtlar",
  logs: "Sistem günlüğü",
  software: "Kurulu yazılımlar",
};

/** A collector this version of the panel does not know keeps its own name. */
export const collectorLabel = (name: string) => COLLECTOR_LABEL[name] ?? name;

/** The outcome of a bulk action, with the reasons of what was left out. */
export function bulkMessage(result: BulkResult): string {
  const text = `${result.changed.length} uyarı güncellendi, ${result.skipped.length} atlandı`;
  if (result.skipped.length === 0) return `${text}.`;
  const count = (reason: string) => result.skipped.filter((item) => item.reason === reason).length;
  const reasons = [
    [count("resolved"), "zaten kapatılmış"],
    [count("unchanged"), "zaten bu durumda"],
    [count("missing"), "bulunamadı"],
  ].filter(([amount]) => amount);
  return `${text} (${reasons.map(([amount, label]) => `${amount} ${label}`).join(", ")}).`;
}

/** The collectors column of the agent table: how many of the reported collectors work. */
export function collectorCell(state: AgentHealthRow | undefined): { text: string; tone: "good" | "critical" | "info"; title: string } {
  if (!state) return { text: "Bildirilmedi", tone: "info", title: "Ajan durum bilgisi bildirmedi" };
  const failing = state.failing.length;
  return {
    text: `${state.collectors - failing}/${state.collectors}`,
    tone: failing ? "critical" : state.collectors ? "good" : "info",
    title: failing ? `Çalışmayan: ${state.failing.map(collectorLabel).join(", ")}` : "Bildirilen toplayıcılar çalışıyor",
  };
}

/** Whether an account, or a computer it exists on, contains the search term. */
export function matchesAccount(account: FleetAccount, term: string): boolean {
  const wanted = term.trim().toLocaleLowerCase("tr-TR");
  if (!wanted) return true;
  return [account.name, ...account.hosts.map((host) => host.name)].some((name) =>
    // Both foldings: account names are not Turkish text, and "ADMIN" must be found by "admin".
    [name.toLocaleLowerCase("tr-TR"), name.toLowerCase()].some((text) => text.includes(wanted) || text.includes(term.trim().toLowerCase())),
  );
}
