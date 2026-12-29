import { api, type Alert, type User } from "./api";
import type { Resolution } from "./governance";

export type BulkAction = "acknowledge" | "resolve" | "assign";

export interface BulkResult {
  changed: number[];
  skipped: { id: number; reason: "missing" | "resolved" | "unchanged" }[];
}

export interface MaintenanceWindow {
  host_id: string;
  name: string;
  until: string;
  reason: string;
  by: string | null;
}

export interface LocalAccount {
  name: string;
  uid: string;
  admin: boolean;
  disabled: boolean | null;
}

export interface FleetAccount {
  name: string;
  admin_on: number;
  hosts: { host_id: string; name: string; admin: boolean }[];
}

export interface FleetAccounts {
  reporting: number;
  hosts_total: number;
  admins: number;
  accounts: FleetAccount[];
  truncated: boolean;
}

export interface AgentStatus {
  collectors: Record<string, { ok: boolean; error: string | null; at: string | null }>;
  queued_events: number;
  dropped_events: number;
  repeated_events: number;
  log_collection: boolean | null;
}

export interface AgentHealthRow {
  host_id: string;
  name: string;
  ts: string;
  collectors: number;
  failing: string[];
  queued_events: number;
  dropped_events: number;
}

export const listUsers = () => api.get<User[]>("/users");
export const updateUser = (id: number, body: { role?: string; full_name?: string; password?: string }) =>
  api.patch<User>(`/users/${id}`, body);
export const revokeSessions = (id: number) => api.post<void>(`/users/${id}/revoke-sessions`);

export const assignAlert = (id: number, username: string | null) => api.post<Alert>(`/alerts/${id}/assign`, { username });
export const bulkAlerts = (ids: number[], action: BulkAction, username: string | null, resolution: Resolution | null = null) =>
  api.post<BulkResult>("/alerts/bulk", { ids, action, username, resolution });

export const startMaintenance = (hostId: string, hours: number, reason: string) =>
  api.put<MaintenanceWindow>(`/hosts/${hostId}/maintenance`, { hours, reason });
export const endMaintenance = (hostId: string) => api.delete(`/hosts/${hostId}/maintenance`);
export const getMaintenance = () => api.get<{ hosts: MaintenanceWindow[] }>("/fleet/maintenance");

export const getHostAccounts = (hostId: string) =>
  api.get<{ ts: string | null; accounts: LocalAccount[] | null }>(`/hosts/${hostId}/accounts`);
export const getFleetAccounts = () => api.get<FleetAccounts>("/fleet/accounts");

export const getAgentStatus = (hostId: string) =>
  api.get<{ ts: string | null; status: AgentStatus | null }>(`/hosts/${hostId}/agent-status`);
export const getFleetAgentStatus = () =>
  api.get<{ hosts: AgentHealthRow[]; reporting: number; hosts_total: number }>("/fleet/agent-status");
