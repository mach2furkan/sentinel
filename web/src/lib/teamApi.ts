/** Types and calls of sessions, enrollment, the rota, notes and the installation check. */
import { api, query, type Severity } from "./api";
import type { DigestSettings } from "./governanceApi";
import type { CheckState } from "./team";
import type { CaseDetail, HostRef } from "./workbenchApi";

export interface PanelSession {
  id: string;
  created_at: string;
  last_used: string;
  expires_at: string;
  address: string;
  client: string;
  current: boolean;
}

export interface EnrollmentKey {
  id: number;
  name: string;
  prefix: string;
  tag: string;
  expires_at: string;
  max_uses: number | null;
  uses: number;
  created_by: string;
  created_at: string;
  state: "active" | "expired" | "used";
  /** Only in the answer that creates it. */
  key?: string;
}

export interface BlockedAgent {
  machine_id: string;
  hostname: string;
  reason: string;
  blocked_by: string;
  blocked_at: string;
  host_id: string | null;
}

export interface AlertGroup {
  key: string;
  title: string;
  severity: Severity;
  alerts: number;
  open: number;
  unowned: number;
  first_seen: string;
  last_seen: string;
  hosts: HostRef[];
  ids: number[];
}

export interface ReviewInput {
  root_cause: string;
  impact: string;
  went_well: string;
  improve: string;
}

export interface HostNote {
  id: number;
  ts: string;
  username: string;
  text: string;
}

export type HourlyMetric = "cpu" | "mem" | "sent" | "recv" | "processes";

export interface Hourly {
  metric: HourlyMetric;
  days: number;
  hours: { hour: number; usual: number | null; high: number | null; today: number | null; samples: number }[];
}

export interface OncallRules {
  enabled: boolean;
  members: string[];
  start: string;
  days: number;
  minute: number;
  utc_offset: number;
  severity: "low" | "medium" | "high" | "critical";
}

export interface Oncall {
  settings: OncallRules;
  on_duty: string | null;
  schedule: { username: string; start: string; end: string; current: boolean }[];
}

export interface WeeklyRules extends DigestSettings {
  weekday: number;
}

export interface Announcement {
  text: string;
  tone: "info" | "warning";
  by: string;
  ts: string;
  until: string | null;
}

export interface Readiness {
  score: number;
  counts: Record<CheckState, number>;
  checks: { key: string; group: string; title: string; state: CheckState; detail: string; advice: string; link: string }[];
}

export const teamApi = {
  sessions: () => api.get<PanelSession[]>("/auth/sessions"),
  endSession: (id: string) => api.delete(`/auth/sessions/${id}`),

  keys: () => api.get<EnrollmentKey[]>("/settings/enrollment/keys"),
  createKey: (body: { name: string; tag: string; hours: number; max_uses: number | null }) => api.post<EnrollmentKey>("/settings/enrollment/keys", body),
  deleteKey: (id: number) => api.delete(`/settings/enrollment/keys/${id}`),
  blocked: () => api.get<BlockedAgent[]>("/settings/enrollment/blocked"),
  unblock: (machine: string) => api.post<void>("/settings/enrollment/unblock", { machine_id: machine }),
  block: (hostId: string, reason: string) => api.post(`/hosts/${hostId}/block`, { reason }),
  renewKey: (hostId: string) => api.post(`/hosts/${hostId}/renew-key`),

  alertGroups: () => api.get<{ groups: AlertGroup[]; alerts: number; truncated: boolean }>("/workbench/alert-groups"),
  mergeCase: (id: number, source: number) => api.post<CaseDetail>(`/cases/${id}/merge`, { source_id: source }),
  saveReview: (id: number, body: ReviewInput) => api.put<CaseDetail>(`/cases/${id}/review`, body),

  notes: (hostId: string) => api.get<HostNote[]>(`/hosts/${hostId}/notes`),
  addNote: (hostId: string, text: string) => api.post<HostNote>(`/hosts/${hostId}/notes`, { text }),
  deleteNote: (hostId: string, id: number) => api.delete(`/hosts/${hostId}/notes/${id}`),
  hourly: (hostId: string, metric: HourlyMetric) =>
    api.get<Hourly>(`/hosts/${hostId}/hourly${query({ metric, tz_offset: -new Date().getTimezoneOffset() })}`),

  zone: () => api.get<{ name: string; now: string | null; names: string[] }>("/settings/timezone"),
  saveZone: (name: string) => api.put<{ name: string; now: string | null }>("/settings/timezone", { name }),
  oncall: () => api.get<Oncall>("/settings/oncall"),
  saveOncall: (body: OncallRules) => api.put<Oncall>("/settings/oncall", body),
  weekly: () => api.get<{ settings: WeeklyRules; text: string }>("/settings/weekly"),
  saveWeekly: (body: WeeklyRules) => api.put<WeeklyRules>("/settings/weekly", body),
  announcement: () => api.get<Announcement | null>("/announcement"),
  saveAnnouncement: (body: { text: string; tone: Announcement["tone"]; hours: number }) => api.put<Announcement | null>("/announcement", body),

  readiness: () => api.get<Readiness>("/system/readiness"),
  support: () => api.download("/system/support", "sentinel-destek.json"),
};
