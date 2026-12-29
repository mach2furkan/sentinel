/** Types and calls of the investigation workbench. */
import type { Alert, EventRow, Severity } from "./api";
import { api, query } from "./api";

export type CaseStatus = "open" | "investigating" | "closed";
export type CaseSeverity = "low" | "medium" | "high" | "critical";

export interface HostRef {
  host_id: string;
  name: string;
}

export interface TagListing {
  tags: { tag: string; hosts: number }[];
  hosts: Record<string, string[]>;
  truncated: boolean;
}

export interface CaseSummary {
  id: number;
  title: string;
  description: string;
  severity: CaseSeverity;
  status: CaseStatus;
  owner: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  closed_by: string | null;
  resolution: string | null;
  alert_count: number;
  host_count: number;
  active_alerts: number;
}

export interface CaseNote {
  id: number;
  ts: string;
  username: string;
  text: string;
}

export interface CaseTask {
  id: number;
  text: string;
  done: boolean;
  done_by: string | null;
  done_at: string | null;
  created_by: string;
  created_at: string;
}

export interface CaseEvidence {
  id: number;
  name: string;
  size: number;
  sha256: string;
  note: string;
  added_by: string;
  added_at: string;
}

export interface CaseDetail extends CaseSummary {
  alerts: Alert[];
  truncated: boolean;
  notes: CaseNote[];
  tasks: CaseTask[];
  evidence: CaseEvidence[];
  review: {
    root_cause: string;
    impact: string;
    went_well: string;
    improve: string;
    updated_by: string;
    updated_at: string;
  } | null;
  hosts: HostRef[];
  first_seen: string | null;
  last_seen: string | null;
}

export interface CaseChanges {
  title?: string;
  description?: string;
  severity?: CaseSeverity;
  status?: CaseStatus;
  owner?: string | null;
  resolution?: string;
}

interface Seen extends HostRef {
  ts: string;
}

export interface TraceSession extends Seen {
  user: string;
  terminal: string;
  origin: string;
  started: number | null;
  remote: boolean;
}

interface TraceAuth {
  failures: number;
  by_host: (HostRef & { failures: number })[];
  last: string | null;
}

export interface UserTrace {
  name: string;
  hours: number;
  retention_days: number;
  sessions_now: TraceSession[];
  processes_now: (Seen & { count: number; programs: string[] })[];
  auth: TraceAuth & { by_address: { address: string; failures: number }[] };
  events: EventRow[];
  events_truncated: boolean;
  hosts: HostRef[];
}

export interface AddressTrace {
  ip: string;
  hours: number;
  retention_days: number;
  internal: boolean;
  blocked: boolean;
  hosts_with_address: HostRef[];
  connections_now: (Seen & {
    protocol: string;
    local_port: number;
    remote_port: number;
    status: string;
    process: string;
  })[];
  connections_truncated: boolean;
  sessions_now: TraceSession[];
  auth: TraceAuth & { users: { user: string; failures: number }[] };
  events: EventRow[];
  events_truncated: boolean;
  alerts: Alert[];
}

interface Inventory {
  days: number;
  retention_days: number;
  events: number;
  truncated: boolean;
}

export interface UsbInventory extends Inventory {
  devices: {
    key: string;
    device: string;
    serial: string | null;
    size: number | null;
    connections: number;
    first_seen: string;
    last_seen: string;
    shared: boolean;
    hosts: (HostRef & { connections: number; last: string })[];
  }[];
  hosts: (HostRef & { devices: number; connections: number })[];
}

export type FileAction = "modified" | "created" | "deleted";

export interface IntegritySummary extends Inventory {
  paths: {
    path: string;
    changes: number;
    actions: Record<FileAction, number>;
    last_change: string;
    last_action: FileAction;
    last_sha256: string | null;
    shared: boolean;
    same_content: boolean;
    hosts: (HostRef & { changes: number; last: string })[];
  }[];
  hosts: (HostRef & { changes: number; paths: number })[];
}

export interface Heatmap {
  days: number;
  tz_offset: number;
  retention_days: number;
  total: number;
  max: number;
  cells: number[][];
  by_day: number[];
  by_hour: number[];
  off_hours_share: number | null;
}

export interface OutageLog {
  days: number;
  total: number;
  ongoing: number;
  truncated: boolean;
  outages: (HostRef & {
    alert_id: number;
    start: string;
    detected: string;
    end: string | null;
    seconds: number;
    ongoing: boolean;
  })[];
  hosts: (HostRef & { count: number; total_seconds: number; longest_seconds: number; last_start: string })[];
}

export interface Handover {
  hours: number;
  start: string;
  end: string;
  generated_at: string;
  alerts: {
    opened: number;
    opened_by_severity: Partial<Record<Severity, number>>;
    acknowledged: number;
    resolved: number;
    resolved_by_system: number;
    resolved_by_operator: number;
    open_total: number;
    still_open: Alert[];
  };
  hosts: {
    total: number;
    online: number;
    went_offline: (HostRef & { alert_id: number; since: string })[];
    new: (HostRef & { enrolled_at: string })[];
  };
  operators: { username: string; acknowledged: number; resolved: number; notes: number }[];
  notes: {
    id: number;
    ts: string;
    username: string;
    text: string;
    alert_id: number;
    title: string;
    host_id: string;
    hostname: string;
  }[];
  events: {
    total: number;
    by_severity: Partial<Record<Severity, number>>;
    top_categories: { category: string; count: number }[];
  };
  cases: Pick<CaseSummary, "id" | "title" | "severity" | "status" | "owner">[];
}

export const workbenchApi = {
  tags: () => api.get<TagListing>("/workbench/tags"),
  setTags: (hostId: string, tags: string[]) => api.put<string[]>(`/hosts/${hostId}/tags`, { tags }),

  cases: (status: CaseStatus | "", limit: number, offset: number) =>
    api.get<{ total: number; items: CaseSummary[] }>(`/cases${query({ status, limit, offset })}`),
  case: (id: number) => api.get<CaseDetail>(`/cases/${id}`),
  createCase: (body: { title: string; description: string; severity: CaseSeverity }) =>
    api.post<CaseDetail>("/cases", body),
  updateCase: (id: number, changes: CaseChanges) => api.patch<CaseDetail>(`/cases/${id}`, changes),
  addCaseAlerts: (id: number, alertIds: number[]) =>
    api.post<CaseDetail>(`/cases/${id}/alerts`, { alert_ids: alertIds }),
  removeCaseAlert: (id: number, alertId: number) => api.delete(`/cases/${id}/alerts/${alertId}`),
  addCaseNote: (id: number, text: string) => api.post<CaseNote>(`/cases/${id}/notes`, { text }),

  traceUser: (name: string, hours: number) => api.get<UserTrace>(`/workbench/trace/user${query({ name, hours })}`),
  traceAddress: (ip: string, hours: number) =>
    api.get<AddressTrace>(`/workbench/trace/address${query({ ip, hours })}`),

  usb: (days: number) => api.get<UsbInventory>(`/workbench/usb${query({ days })}`),
  integrity: (days: number) => api.get<IntegritySummary>(`/workbench/integrity${query({ days })}`),
  heatmap: (params: { days: number; category: string; severity: string; host_id: string }) =>
    api.get<Heatmap>(`/workbench/heatmap${query({ ...params, tz_offset: -new Date().getTimezoneOffset() })}`),
  outages: (days: number) => api.get<OutageLog>(`/workbench/outages${query({ days })}`),
  handover: (hours: number) => api.get<Handover>(`/workbench/handover${query({ hours })}`),
};
