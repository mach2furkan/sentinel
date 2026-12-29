/** Types and calls of automation, governance and access. */
import { api, query, type Severity } from "./api";
import type { AuditEntry } from "./api";
import type { IndicatorKind, PlanTime, Resolution } from "./governance";
import type { CaseDetail, CaseSeverity, HostRef } from "./workbenchApi";

export interface Playbook {
  key: string;
  title: string;
  steps: { phase: string; phase_label: string; text: string }[];
}

export interface RuleInput {
  name: string;
  description: string;
  severity: CaseSeverity;
  category: string;
  contains: string;
  username: string;
  tag: string;
  threshold: number;
  window_minutes: number;
  enabled: boolean;
}

export interface CustomRule extends RuleInput {
  id: number;
  created_by: string;
  created_at: string;
  active_alerts: number;
  alerts_30d: number;
}

export interface RulePreview {
  days: number;
  events: number;
  alerts: number;
  truncated: boolean;
  hosts: (HostRef & { events: number; alerts: number })[];
  samples: { ts: string; hostname: string; message: string }[];
}

export interface Indicator {
  id: number;
  kind: IndicatorKind;
  value: string;
  severity: CaseSeverity;
  note: string;
  expires_at: string | null;
  expired: boolean;
  created_by: string;
  created_at: string;
  alerts: number;
}

export interface IndicatorImport {
  added: number;
  existing: number;
  rejected: { line: number; text: string; reason: string }[];
  rejected_count: number;
}

export interface IndicatorScan {
  days: number;
  indicators: number;
  matched: number;
  hosts: number;
  truncated: boolean;
  hits: (HostRef & {
    indicator_id: number;
    kind: IndicatorKind;
    indicator: string;
    severity: Severity;
    source: string;
    count: number;
    last: string;
    value: string;
  })[];
}

export interface Profiles {
  keys: string[];
  general: Record<string, number>;
  profiles: { tag: string; overrides: Record<string, number>; hosts: number; updated_by: string; updated_at: string }[];
}

export interface PlanInput extends PlanTime {
  name: string;
  tag: string;
  enabled: boolean;
}

export interface Plan extends PlanInput {
  id: number;
  created_by: string;
  hosts: number;
  active_until: string | null;
  next_start: string | null;
}

export interface BackupResult {
  rules: number;
  plans: number;
  profiles: number;
  indicators: number;
  software: number;
  thresholds: number;
  sla: boolean;
}

interface Outcome {
  met: number;
  missed: number;
  waiting: number;
}

export type SlaTargets = Record<CaseSeverity, { ack: number; resolve: number }>;

export interface SlaReport {
  days: number;
  truncated: boolean;
  severities: {
    severity: CaseSeverity;
    target: { ack: number; resolve: number };
    ack: Outcome;
    resolve: Outcome;
    alerts: number;
    ack_share: number | null;
    resolve_share: number | null;
  }[];
  totals: Record<"ack" | "resolve", { met: number; missed: number; share: number | null }>;
  breaches: {
    alert_id: number;
    host_id: string;
    hostname: string;
    title: string;
    severity: Severity;
    assigned_to: string | null;
    stage: "ack" | "resolve";
    due: string;
    overdue_seconds: number;
  }[];
  breach_count: number;
}

export interface RuleQuality {
  days: number;
  judged: number;
  unjudged: number;
  noisy: number;
  rules: (Record<Resolution, number> & {
    rule_key: string;
    title: string;
    judged: number;
    unjudged: number;
    precision: number | null;
    noisy: boolean;
  })[];
}

export interface Compliance {
  generated_at: string;
  hosts: number;
  score: number | null;
  satisfied: number;
  assessed: number;
  total: number;
  controls: {
    key: string;
    title: string;
    cis: string;
    iso: string;
    advice: string;
    scope: "host" | "account" | "server";
    passed: number;
    failed: number;
    unknown: number;
    share: number | null;
    failing: HostRef[];
  }[];
}

interface PeriodFigures {
  opened: number;
  by_severity: Record<CaseSeverity, number>;
  closed: number;
  closed_by_people: number;
  true_positives: number;
  false_positives: number;
  hosts: number;
  ack_minutes: number | null;
  resolve_minutes: number | null;
}

export interface Executive {
  days: number;
  start: string;
  end: string;
  truncated: boolean;
  current: PeriodFigures;
  previous: PeriodFigures;
  comparable: boolean;
  breaches: number;
  offline: number;
  hosts: number;
  open_critical: number;
  active: number;
  sla_share: number | null;
  resolve_share: number | null;
  posture: number | null;
  grade: string | null;
  changes: Record<"opened" | "closed" | "hosts" | "ack_minutes" | "resolve_minutes", number | null>;
  highlights: { tone: "critical" | "high" | "medium" | "good"; text: string }[];
  top_hosts: (HostRef & { alerts: number; critical: number })[];
  top_rules: { rule_key: string; title: string; alerts: number }[];
}

export interface FleetSoftware {
  reporting: number;
  hosts_total: number;
  total: number;
  mixed: number;
  single: number;
  programs: {
    name: string;
    vendor: string;
    host_count: number;
    versions: { version: string; hosts: number }[];
    hosts: HostRef[];
  }[];
}

export interface Retention {
  metrics_days: number;
  events_days: number;
  alerts_days: number;
}

export interface Storage {
  total_bytes: number;
  tables: { name: string; bytes: number; rows: number }[];
  oldest: Record<string, string | null>;
  rows_last_day: Record<string, number>;
  retention: Retention;
}

export interface DigestSettings {
  enabled: boolean;
  minute: number;
  utc_offset: number;
}

export interface Delivery {
  ts: string;
  kind: string;
  text: string;
  ok: boolean;
  error: string | null;
  milliseconds: number;
}

export interface Notifications {
  enabled: boolean;
  sent: number;
  failed: number;
  last_error: string | null;
  deliveries: Delivery[];
  digest: DigestSettings;
  /** Whether webhook messages carry a signature. */
  signed: boolean;
  syslog: {
    enabled: boolean;
    protocol: "udp" | "tcp" | "tls";
    sent: number;
    failed: number;
    last_error: string | null;
    deliveries: Delivery[];
  };
  mail: {
    enabled: boolean;
    receivers: number;
    sent: number;
    failed: number;
    last_error: string | null;
    deliveries: Delivery[];
  };
}

export interface ApiKeyRow {
  id: number;
  name: string;
  prefix: string;
  expires_at: string | null;
  expired: boolean;
  last_used: string | null;
  created_by: string;
  created_at: string;
}

const auto = "/automation";

export const governanceApi = {
  rules: () => api.get<CustomRule[]>(`${auto}/rules`),
  saveRule: (id: number | null, body: RuleInput) =>
    id === null ? api.post<CustomRule>(`${auto}/rules`, body) : api.put<CustomRule>(`${auto}/rules/${id}`, body),
  deleteRule: (id: number) => api.delete(`${auto}/rules/${id}`),
  previewRule: (body: RuleInput, days: number) => api.post<RulePreview>(`${auto}/rules/preview${query({ days })}`, body),

  indicators: (params: { kind: string; q: string; limit: number; offset: number }) =>
    api.get<{ total: number; items: Indicator[] }>(`${auto}/indicators${query(params)}`),
  importIndicators: (body: { text: string; severity: CaseSeverity; days: number | null }) =>
    api.post<IndicatorImport>(`${auto}/indicators/import`, body),
  deleteIndicator: (id: number) => api.delete(`${auto}/indicators/${id}`),
  scan: (days: number) => api.get<IndicatorScan>(`${auto}/indicators/scan${query({ days })}`),

  profiles: () => api.get<Profiles>(`${auto}/profiles`),
  saveProfile: (tag: string, overrides: Record<string, number>) =>
    api.put(`${auto}/profiles/${encodeURIComponent(tag)}`, { overrides }),
  deleteProfile: (tag: string) => api.delete(`${auto}/profiles/${encodeURIComponent(tag)}`),

  plans: () => api.get<Plan[]>(`${auto}/plans`),
  savePlan: (id: number | null, body: PlanInput) =>
    id === null ? api.post<Plan>(`${auto}/plans`, body) : api.put<Plan>(`${auto}/plans/${id}`, body),
  deletePlan: (id: number) => api.delete(`${auto}/plans/${id}`),

  backup: () => api.get<Record<string, unknown>>(`${auto}/backup`),
  restore: (document: unknown) => api.post<BackupResult>(`${auto}/backup`, document),

  sla: (days: number) => api.get<SlaReport>(`/sla${query({ days })}`),
  saveSla: (body: SlaTargets) => api.put<SlaTargets>("/settings/sla", body),
  quality: (days: number) => api.get<RuleQuality>(`/rules/quality${query({ days })}`),
  compliance: () => api.get<Compliance>("/compliance"),
  executive: (days: number) => api.get<Executive>(`/reports/executive${query({ days })}`),
  software: (q: string, limit: number, offset: number) =>
    api.get<FleetSoftware>(`/fleet/software${query({ q, limit, offset })}`),
  hostSoftware: (hostId: string) =>
    api.get<{ ts: string | null; programs: { name: string; version: string; vendor: string }[] | null }>(`/hosts/${hostId}/software`),

  storage: () => api.get<Storage>("/system/storage"),
  saveRetention: (body: Retention) => api.put<Retention>("/settings/retention", body),
  notifications: () => api.get<Notifications>("/notifications"),
  testNotification: () => api.post<Delivery>("/notifications/test"),
  digestPreview: () => api.get<{ text: string }>("/notifications/digest"),
  saveDigest: (body: DigestSettings) => api.put<DigestSettings>("/settings/digest", body),

  factor: () => api.get<{ enabled: boolean; since: string | null; recovery_left: number }>("/auth/2fa"),
  setupFactor: () => api.post<{ secret: string; uri: string }>("/auth/2fa/setup"),
  enableFactor: (code: string) => api.post<{ recovery_codes: string[] }>("/auth/2fa/enable", { code }),
  disableFactor: (password: string) => api.post<void>("/auth/2fa/disable", { password }),
  resetFactor: (userId: number) => api.delete(`/users/${userId}/2fa`),
  history: () => api.get<{ failed_7d: number; items: AuditEntry[] }>("/auth/history"),
  keys: () => api.get<ApiKeyRow[]>("/api-keys"),
  createKey: (body: { name: string; days: number | null }) => api.post<ApiKeyRow & { key: string }>("/api-keys", body),
  deleteKey: (id: number) => api.delete(`/api-keys/${id}`),

  addTask: (caseId: number, text: string) => api.post<CaseDetail>(`/cases/${caseId}/tasks`, { text }),
  tasksFromPlaybook: (caseId: number) => api.post<CaseDetail>(`/cases/${caseId}/tasks/from-playbook`),
  setTask: (caseId: number, id: number, done: boolean) => api.patch<CaseDetail>(`/cases/${caseId}/tasks/${id}`, { done }),
  deleteTask: (caseId: number, id: number) => api.delete(`/cases/${caseId}/tasks/${id}`),
};
