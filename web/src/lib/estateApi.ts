import { api, query } from "./api";
import type { AssetRow, Criticality } from "./estate";
import type { Resolution } from "./governance";
import type { Delivery } from "./governanceApi";
import type { CaseDetail } from "./workbenchApi";

export interface AssetInput {
  criticality: Criticality;
  owner: string;
  location: string;
  asset_no: string;
  note: string;
}

export interface Asset extends AssetInput {
  priority: number;
  updated_by: string | null;
  updated_at: string | null;
}

export interface Group {
  tag: string | null;
  hosts: number;
  online: number;
  average_risk: number;
  highest_risk: number;
  alerts: Record<"critical" | "high" | "medium" | "low", number>;
}

export interface StaleHost {
  host_id: string;
  name: string;
  os_name: string;
  ip_address: string;
  last_seen: string | null;
  enrolled_at: string;
  owner: string;
  location: string;
}

export interface AlertHistory {
  total: number;
  same_host: number;
  outcomes: Partial<Record<Resolution, number>>;
  median_minutes: number | null;
  recent: {
    id: number;
    host_id: string;
    hostname: string;
    title: string;
    first_seen: string;
    resolved_at: string | null;
    resolved_by: string | null;
    resolution: Resolution | null;
    status: string;
  }[];
}

export interface TrendWeek {
  start: string;
  opened: number;
  resolved: number;
  ack_minutes: number | null;
  resolve_minutes: number | null;
  false_share: number | null;
}

export interface Suggestion {
  key: string;
  label: string;
  unit: string;
  current: number;
  p99: number | null;
  samples: number;
  over: number;
  alerts: number;
  judged: number;
  noise: number;
  action: "raise" | "lower" | "profile" | "keep" | "none";
  value: number | null;
  reason: string;
}

export interface AlertingRules {
  quiet: boolean;
  quiet_start: number;
  quiet_end: number;
  utc_offset: number;
  escalate_minutes: number;
  escalate_severity: "low" | "medium" | "high" | "critical";
  auto_case: "off" | "high" | "critical";
}

export interface UpkeepRules {
  seal: boolean;
  backup: boolean;
  keep: number;
  minute: number;
  utc_offset: number;
}

export interface BackupOutcome {
  ts: string;
  ok: boolean;
  error: string | null;
  name?: string;
  bytes?: number;
  rows?: number;
}

export interface Upkeep {
  settings: UpkeepRules;
  backup_ready: boolean;
  files: { name: string; bytes: number; created_at: string }[];
  channels: number;
  last_backup: BackupOutcome | null;
  last_seal: { ts: string; ok: boolean; error: string | null; last_id: number } | null;
}

export interface NetworkRules {
  enabled: boolean;
  allowed: string[];
  own_address: string;
}

export const estateApi = {
  assets: () => api.get<AssetRow[]>("/fleet/assets"),
  assetsCsv: () => api.download("/fleet/assets.csv", "sentinel-varliklar.csv"),
  asset: (hostId: string) => api.get<Asset>(`/hosts/${hostId}/asset`),
  saveAsset: (hostId: string, body: AssetInput) => api.put<Asset>(`/hosts/${hostId}/asset`, body),
  groups: () => api.get<{ groups: Group[]; untagged: Group | null }>("/fleet/groups"),
  stale: (days: number) => api.get<StaleHost[]>(`/fleet/stale${query({ days })}`),
  removeStale: (days: number, hostIds: string[]) => api.post<{ removed: number; kept: number }>("/fleet/stale/remove", { days, host_ids: hostIds }),

  history: (alertId: number) => api.get<AlertHistory>(`/alerts/${alertId}/history`),
  trend: (weeks: number) => api.get<TrendWeek[]>(`/reports/response-trend${query({ weeks })}`),
  suggestions: () => api.get<{ days: number; items: Suggestion[] }>("/thresholds/suggestions"),

  addEvidence: (caseId: number, body: { name: string; size: number; sha256: string; note: string }) => api.post<CaseDetail>(`/cases/${caseId}/evidence`, body),
  exportCase: (caseId: number, format: "md" | "json") => api.download(`/cases/${caseId}/export${query({ format })}`, `sentinel-vaka-${caseId}.${format}`),

  testSyslog: () => api.post<Delivery>("/notifications/test?channel=syslog"),
  alerting: () => api.get<AlertingRules & { quiet_now: boolean }>("/settings/alerting"),
  saveAlerting: (body: AlertingRules) => api.put<AlertingRules & { quiet_now: boolean }>("/settings/alerting", body),
  upkeep: () => api.get<Upkeep>("/system/upkeep"),
  saveUpkeep: (body: UpkeepRules) => api.put<UpkeepRules>("/settings/upkeep", body),
  backup: () => api.post<BackupOutcome>("/system/backups"),
  checkBackup: (name: string) => api.post<{ ok: boolean; error: string | null; tables?: number; rows?: number }>(`/system/backups/${encodeURIComponent(name)}/check`),
  network: () => api.get<NetworkRules>("/settings/network"),
  saveNetwork: (body: { enabled: boolean; allowed: string[] }) => api.put<NetworkRules>("/settings/network", body),
};
