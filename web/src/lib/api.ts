const TOKEN_KEY = "sentinel.token";

import type { Resolution } from "./governance";
import type { Playbook } from "./governanceApi";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "open" | "acknowledged" | "resolved";

export interface User {
  id: number;
  username: string;
  full_name: string;
  role: "admin" | "viewer";
  created_at: string;
  last_login: string | null;
  /** Present in the list of users only. */
  two_factor?: boolean;
}

export interface HostSummary {
  id: string;
  hostname: string;
  display_name: string;
  description: string;
  os_name: string;
  os_version: string;
  ip_address: string;
  agent_version: string;
  status: "online" | "offline";
  last_seen: string | null;
  enrolled_at: string;
  risk_score: number;
  open_alerts: number;
  cpu: number | null;
  mem: number | null;
  disk: number | null;
  /** End of the open maintenance window; null when the host is not in maintenance. */
  maintenance_until: string | null;
  /** End of the open window of a weekly maintenance plan. */
  planned_until: string | null;
}

export interface Disk {
  mount: string;
  device: string;
  fstype: string;
  total: number;
  used: number;
  percent: number;
}

export interface Metrics {
  cpu_percent: number;
  cpu_per_core: number[];
  cpu_freq_mhz: number | null;
  mem_total: number;
  mem_used: number;
  mem_percent: number;
  swap_total: number;
  swap_percent: number;
  disks: Disk[];
  disk_read_rate: number;
  disk_write_rate: number;
  net_sent_rate: number;
  net_recv_rate: number;
  uptime_seconds: number;
  temperature_c: number | null;
  gpu: { name: string; util_percent: number | null; mem_percent: number | null; temperature_c: number | null } | null;
  battery?: { percent: number; plugged: boolean | null };
  process_count: number;
  connection_count: number;
}

export interface HostDetail extends HostSummary {
  arch: string;
  cpu_model: string;
  cpu_cores: number;
  memory_total: number;
  metrics: Metrics | null;
  maintenance_reason: string | null;
  maintenance_by: string | null;
}

export interface MetricPoint {
  t: string;
  cpu: number | null;
  mem: number | null;
  swap: number | null;
  disk: number | null;
  disk_read_rate: number | null;
  disk_write_rate: number | null;
  net_sent_rate: number | null;
  net_recv_rate: number | null;
  temperature: number | null;
  gpu: number | null;
  process_count: number | null;
  connection_count: number | null;
}

export interface ProcessRow {
  pid: number;
  ppid: number | null;
  name: string;
  user: string;
  exe: string;
  status: string;
  threads: number;
  started: number | null;
  cpu: number;
  mem: number;
  mem_bytes: number;
}

export interface Connection {
  protocol: string;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  status: string;
  pid: number | null;
  process: string;
}

export interface ListeningSocket {
  protocol: string;
  ip: string;
  port: number;
  pid: number | null;
  process: string;
}

export interface SecurityAudit {
  firewall?: { enabled: boolean | null; profiles?: { name: string; enabled: boolean }[] };
  antivirus?: {
    name: string | null;
    enabled: boolean | null;
    realtime: boolean | null;
    definitions_age_days: number | null;
    version?: string;
  };
  updates?: {
    last_installed: string | null;
    days_since: number | null;
    recent?: { id: string; description: string; installed_on: string | null }[];
  };
  startup_items?: { name: string; command: string; location: string; user: string }[];
  uac_enabled?: boolean | null;
}

export interface Snapshot<T> {
  ts: string | null;
  data: T | null;
}

export interface MitreTechnique {
  id: string;
  name: string;
}

export interface RuleInfo {
  key: string;
  title: string;
  category: string;
  severity: Severity;
  kind: "state" | "event";
  description: string;
  mitre: MitreTechnique[];
  settings: Record<string, number | number[] | string[] | null>;
  active_alerts: number;
  alerts_30d: number;
}

export interface MitreTechniqueCell {
  id: string;
  name: string;
  rules: { key: string; title: string; severity: Severity }[];
  active: number;
  recent: number;
}

export interface MitreMatrix {
  tactics: { id: string; title: string; techniques: MitreTechniqueCell[]; active: number; recent: number }[];
  techniques: number;
  rules_mapped: number;
  rules_total: number;
}

export interface Posture {
  score: number | null;
  grade: "A" | "B" | "C" | "D" | "F" | null;
  passed: number;
  failed: number;
  unknown: number;
  checks: { key: string; title: string; weight: number; status: "pass" | "fail" | "unknown"; note: string }[];
}

export interface HuntResult {
  query: string;
  total: number;
  truncated: boolean;
  hosts: number;
  counts: Record<"process" | "connection" | "listening" | "startup", number>;
  items: {
    type: "process" | "connection" | "listening" | "startup";
    host_id: string;
    hostname: string;
    title: string;
    detail: string;
    seen: string | null;
    pid?: number | null;
  }[];
}

export interface FleetHostRef {
  host_id: string;
  hostname: string;
}

export interface Exposure {
  hosts: number;
  ports: number;
  risky: number;
  items: { protocol: string; port: number; risky: boolean; host_count: number; processes: string[]; hosts: FleetHostRef[] }[];
}

export interface ProcessInventory {
  hosts: number;
  programs: number;
  rare: number;
  flagged: number;
  items: {
    name: string;
    instances: number;
    host_count: number;
    hosts: FleetHostRef[];
    paths: string[];
    users: string[];
    flagged: boolean;
    rare: boolean;
  }[];
}

export interface NetworkMap {
  endpoints: number;
  hosts: number;
  connections: number;
  shared: number;
  flagged: number;
  items: {
    address: string;
    connections: number;
    host_count: number;
    hosts: (FleetHostRef & { connections: number })[];
    ports: number[];
    processes: string[];
    scope: "public" | "internal";
    flag: "blocked" | "port" | null;
  }[];
  graph: {
    hosts: { id: string; name: string }[];
    endpoints: { address: string; scope: "public" | "internal"; flag: "blocked" | "port" | null; connections: number }[];
    edges: { host_id: string; address: string; connections: number }[];
  };
}

export interface FleetPosture {
  average: number | null;
  grade: Posture["grade"];
  evaluated: number;
  hosts: number;
  grades: Record<"A" | "B" | "C" | "D" | "F", number>;
  failing: { key: string; title: string; weight: number; hosts: number }[];
  items: (FleetHostRef & { score: number; grade: NonNullable<Posture["grade"]>; failed: string[] })[];
}

export interface RiskTrend {
  hours: number;
  hosts: number;
  points: { t: string; average: number; highest: number; alerts: number; serious: number }[];
}

export interface Duration {
  count: number;
  median_seconds: number | null;
  mean_seconds: number | null;
}

export interface ResponseMetrics {
  days: number;
  opened: number;
  closed_by_system: number;
  closed_by_operator: number;
  acknowledge: Duration;
  resolve: Duration;
  resolve_by_severity: Record<string, Duration>;
  waiting: number;
  waiting_over_day: number;
  oldest_waiting_seconds: number | null;
}

export interface AlertNote {
  id: number;
  ts: string;
  username: string;
  text: string;
}

export interface EventRecord {
  id: number;
  host_id: string;
  ts: string;
  category: string;
  severity: Severity;
  message: string;
}

export interface AlertEvidence {
  alert: Alert;
  rule: { key: string; title: string; description: string; kind: string; tactics: { id: string; name: string }[] } | null;
  metric: {
    column: string;
    label: string;
    unit: string;
    threshold: number | null;
    points: { t: string; value: number }[];
    opened: string;
    closed: string | null;
  } | null;
  window: { start: string; end: string };
  events: EventRecord[];
  related: Alert[];
  notes: AlertNote[];
  playbook: Playbook | null;
}

export interface AuthWatch {
  hours: number;
  total: number;
  failures: number;
  kinds: Record<string, number>;
  points: { t: string; failures: number; other: number }[];
  users: { user: string; failures: number; hosts: number; addresses: number; last_seen: string }[];
  addresses: { address: string; failures: number; users: number; hosts: number; scope: "internal" | "public"; last_seen: string }[];
  hosts: (FleetHostRef & { failures: number; other: number })[];
  spray: { address: string; users: number; failures: number }[];
  brute: { user: string; address: string; failures: number }[];
  recent: (FleetHostRef & { t: string; kind: string; user: string; address: string })[];
}

export interface RuleActivity {
  days: number;
  rules_total: number;
  rules_fired: number;
  rules_silent: number;
  alerts: number;
  flapping: number;
  items: {
    key: string;
    title: string;
    category: string;
    severity: string;
    kind: string;
    fired: number;
    hosts: number;
    active: number;
    closed_by_system: number;
    closed_by_operator: number;
    repeats: number;
    median_open_seconds: number | null;
    last_fired: string | null;
    muted: boolean;
    flapping: boolean;
  }[];
}

export interface SystemHealth {
  version: string;
  uptime_seconds: number;
  ingest: { count_total: number; per_minute: number; p50_ms: number | null; p95_ms: number | null; max_ms: number | null; mean_ms: number | null };
  requests: { group: string; total: number; errors: number }[];
  rejected_oversize: number;
  duplicate_events: number;
  cache_hit_ratio: number | null;
  live_sessions: number;
  database: { size_bytes: number; rows: Record<string, number>; oldest_sample: string | null };
  retention_days: number;
  offline_after_seconds: number;
  agents: (FleetHostRef & { agent_version: string; last_seen: string | null; status: "online" | "offline"; lag_seconds: number | null })[];
  agent_versions: Record<string, number>;
  outdated_agents: number;
}

export type TimelineType = "alert_opened" | "alert_acknowledged" | "alert_resolved" | "note" | "event";

export interface HostTimeline {
  hours: number;
  truncated: boolean;
  counts: Partial<Record<TimelineType, number>>;
  buckets: { t: string; critical: number; high: number; medium: number; low: number; info: number }[];
  items: { t: string; type: TimelineType; severity: Severity; title: string; detail: string; actor: string | null; alert_id: number | null }[];
}

export interface Mute {
  id: number;
  host_id: string | null;
  hostname: string | null;
  rule_prefix: string;
  until: string;
  reason: string;
  created_by: string;
  created_at: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  username: string;
  action: string;
  target: string;
  details: Record<string, unknown> | null;
  address: string;
}

export interface AuditVerification {
  valid: boolean;
  entries: number;
  verified: number;
  unchained: number;
  broken: { id: number; reason: "content" | "link" | "missing" } | null;
  head: string;
}

export interface RiskBreakdown {
  score: number;
  uncapped: number;
  capped: boolean;
  weights: Record<string, number>;
  items: { alert_id: number; rule_key: string; title: string; severity: Severity; status: AlertStatus; weight: number }[];
}

export interface Alert {
  id: number;
  host_id: string;
  hostname: string | null;
  rule_key: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  details: Record<string, unknown> | null;
  mitre: MitreTechnique[];
  status: AlertStatus;
  count: number;
  first_seen: string;
  last_seen: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  assigned_to: string | null;
  resolution: Resolution | null;
  /** When it was announced again because nobody had taken it up. */
  escalated_at: string | null;
}

export interface EventRow {
  id: number;
  host_id: string;
  hostname: string | null;
  ts: string;
  category: string;
  severity: Severity;
  message: string;
  details: Record<string, unknown> | null;
}

export interface Page<T> {
  total: number;
  items: T[];
}

export interface Overview {
  hosts: { total: number; online: number; offline: number };
  alerts: {
    total: number;
    by_severity: Record<"critical" | "high" | "medium" | "low", number>;
    by_category: { category: string; count: number }[];
  };
  events_24h: number;
  avg_cpu: number | null;
  avg_mem: number | null;
  fleet: { t: string; cpu: number; mem: number }[];
  events_by_hour: { t: string; count: number }[];
  top_risk: HostSummary[];
  recent_alerts: Alert[];
}

export interface SystemInfo {
  version: string;
  kibana_url: string;
  grafana_url: string;
  retention_days: number;
  offline_after_seconds: number;
  elasticsearch: { enabled: boolean; queued: number; shipped: number; failed: number; last_error: string | null };
  mail: { enabled: boolean };
  webhook: { enabled: boolean; queued: number; sent: number; failed: number; last_error: string | null };
  metrics_enabled: boolean;
  /** Name of the time zone the installation works in; empty for a fixed distance to UTC. */
  timezone: string;
}

export interface ReportSummary {
  days: number;
  since: string;
  generated_at: string;
  hosts: {
    host_id: string;
    hostname: string;
    os_name: string;
    risk_score: number;
    avg_cpu: number | null;
    max_cpu: number | null;
    avg_mem: number | null;
    max_mem: number | null;
    max_disk: number | null;
    samples: number | null;
    alerts_total: number;
    alerts_critical: number;
    alerts_high: number;
    alerts_medium: number;
    alerts_low: number;
    events_total: number;
  }[];
  alerts_by_category: { category: string; count: number }[];
  top_rules: {
    rule_key: string;
    title: string;
    category: string | null;
    alerts: number;
    hosts: number;
    occurrences: number;
    mitre: MitreTechnique[];
  }[];
}

export interface RecentReadings {
  minutes: number;
  bucket_seconds: number;
  generated_at: string;
  hosts: Record<string, { t: string; cpu: number | null; mem: number | null; recv: number | null; sent: number | null }[]>;
}

export interface EventRate {
  minutes: number;
  points: { t: string; total: number; urgent: number }[];
}

export interface Availability {
  hours: number;
  generated_at: string;
  start: string;
  slot_seconds: number;
  bucket_seconds: number;
  fleet: number | null;
  hosts: { host_id: string; name: string; availability: number | null; down_seconds: number; buckets: (number | null)[] }[];
}

export interface CapacityTrend {
  current: number | null;
  per_day: number | null;
  r2: number | null;
  days_to_warn: number | null;
  days_to_full: number | null;
}

export interface Capacity {
  days: number;
  generated_at: string;
  disk_limit: number;
  memory_limit: number;
  hosts: {
    host_id: string;
    name: string;
    samples: number;
    span_hours: number;
    enough: boolean;
    disk: CapacityTrend;
    mem: CapacityTrend;
    disks: { mount: string; total: number; used: number; percent: number }[];
  }[];
}

export interface ProcessHistory {
  minutes: number;
  bucket_seconds: number;
  metric: "cpu" | "mem";
  names: string[];
  points: { t: string; values: (number | null)[] }[];
  programs: { name: string; peak: number; peak_ts: string; average: number; buckets: number }[];
  buckets: number;
}

export interface ListeningPort {
  protocol: string;
  ip: string;
  port: number;
  process: string;
}

export interface StartupEntry {
  name: string;
  command: string;
  location: string;
  user: string;
}

export interface DriftResult {
  listening_added: ListeningPort[];
  listening_removed: ListeningPort[];
  startup_added: StartupEntry[];
  startup_removed: StartupEntry[];
  programs_added: string[];
  total: number;
}

export interface BaselineInfo {
  ts: string;
  created_by: string;
  counts: { programs: number; listening: number; startup: number };
}

export interface HostDrift {
  baseline: BaselineInfo | null;
  reported_at: string | null;
  drift: DriftResult | null;
}

export interface FleetDrift {
  with_baseline: number;
  drifted: number;
  hosts: {
    host_id: string;
    name: string;
    baseline_ts: string | null;
    created_by: string | null;
    total: number | null;
    counts: Record<Exclude<keyof DriftResult, "total">, number> | null;
  }[];
}

export interface UserSession {
  user: string;
  terminal: string;
  origin: string;
  started: number | null;
  remote: boolean;
}

export interface HostSessions {
  ts: string | null;
  sessions: UserSession[] | null;
}

export interface FleetSessions {
  sessions: number;
  remote: number;
  reporting: number;
  hosts: { host_id: string; name: string; ts: string; sessions: UserSession[] }[];
  users: { user: string; sessions: number; remote: number; hosts: { host_id: string; name: string }[] }[];
}

export interface SearchResults {
  hosts: { id: string; name: string; ip_address: string; os_name: string }[];
  alerts: { id: number; title: string; severity: Severity; host_id: string; hostname: string }[];
  rules: { key: string; title: string; severity: Severity }[];
}

export type Thresholds = Record<string, number | number[] | string[]>;

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export const tokenStore = {
  get: () => localStorage.getItem(TOKEN_KEY),
  set: (token: string) => localStorage.setItem(TOKEN_KEY, token),
  clear: () => localStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler;
}

let replacement: Promise<unknown> | null = null;

/**
 * Changes the own password. The server ends every session of the account and answers with the token the
 * panel continues with. Requests that were under way with the old token are refused meanwhile; they wait
 * for the outcome (see send) instead of signing the user out.
 */
export async function changePassword(current: string, next: string): Promise<void> {
  const work = api
    .post<{ token: string }>("/auth/password", { current_password: current, new_password: next })
    .then((result) => tokenStore.set(result.token));
  replacement = work;
  try {
    await work;
  } finally {
    replacement = null;
  }
}

/** The reason a request was refused. The server's own rules explain themselves; the texts of the library are not shown. */
export function validationText(problems: { type?: string; msg?: string }[]): string {
  const own = problems.find((item) => item.type === "value_error" && item.msg);
  return own?.msg?.replace(/^Value error, /, "") ?? "Gönderilen bilgiler geçersiz";
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = tokenStore.get();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");

  let response: Response;
  try {
    response = await fetch(`/api${path}`, { ...init, headers });
  } catch {
    throw new ApiError(0, "Sunucuya ulaşılamıyor. Ağ bağlantınızı kontrol edin.");
  }
  let signedOut = response.status === 401 && !path.startsWith("/auth/login");
  if (signedOut && !path.startsWith("/auth/password")) {
    if (replacement) await replacement.catch(() => {});
    const current = tokenStore.get();
    if (token && current && current !== token) {
      // The token was replaced while the request was under way: this refusal says nothing about the new one.
      if (!init.method || init.method === "GET") return send(path, init);
      signedOut = false;
    }
  }
  if (!response.ok) {
    let message = `İstek başarısız oldu (${response.status})`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") message = body.detail;
      else if (Array.isArray(body.detail)) message = validationText(body.detail);
    } catch {
      /* response had no JSON body */
    }
    if (signedOut) onUnauthorized();
    throw new ApiError(response.status, message);
  }
  return response;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await send(path, init);
  return response.status === 204 ? (undefined as T) : response.json();
}

export function query(params: Record<string, string | number | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== "") search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) }),
  put: <T>(path: string, body: unknown) => request<T>(path, { method: "PUT", body: JSON.stringify(body) }),
  patch: <T>(path: string, body: unknown) => request<T>(path, { method: "PATCH", body: JSON.stringify(body) }),
  delete: (path: string) => request<void>(path, { method: "DELETE" }),

  async download(path: string, filename: string) {
    const response = await send(path);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  },
};
