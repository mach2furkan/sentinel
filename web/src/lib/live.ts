import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { tokenStore, type EventRow, type HostSummary } from "./api";
import type { LivePoint } from "./ops";

const FLUSH_MS = 2000;
const RECONNECT_MS = 4000;

/** Dispatched on the window for every alert the server opens; the detail is the alert. */
export const ALERT_EVENT = "sentinel:alert";

/** Dispatched for every reading an agent reports; the detail is a LiveSample. */
export const SAMPLE_EVENT = "sentinel:sample";
/** Dispatched for the events of every report; the detail is the list of events, oldest first. */
export const EVENTS_EVENT = "sentinel:events";

export interface LiveSample {
  host_id: string;
  point: LivePoint;
  host?: HostSummary;
}

interface LiveMessage {
  type: "host" | "alert" | "events";
  host_id?: string;
  alert?: unknown;
  host?: HostSummary;
  sample?: { t: string; cpu: number | null; mem: number | null; recv: number | null; sent: number | null };
  items?: EventRow[];
}

/**
 * Keeps cached data fresh from the server push channel. Messages only mark
 * query keys as stale; invalidations are batched so a large fleet reporting
 * every few seconds does not trigger a request per message.
 */
export function useLiveUpdates(enabled: boolean): boolean {
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled) return;
    let socket: WebSocket | null = null;
    let closed = false;
    let retry: number | undefined;
    let lastPulse = 0;
    const dirty = new Map<string, unknown[]>();

    const mark = (...key: unknown[]) => dirty.set(JSON.stringify(key), key);

    const flush = window.setInterval(() => {
      for (const key of dirty.values()) queryClient.invalidateQueries({ queryKey: key });
      dirty.clear();
    }, FLUSH_MS);

    const connect = () => {
      const token = tokenStore.get();
      if (!token || closed) return;
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      // The token travels as a subprotocol: in the address it would be written to access logs.
      socket = new WebSocket(`${protocol}//${location.host}/api/ws`, ["sentinel", token]);
      socket.onopen = () => setConnected(true);
      socket.onmessage = (message) => {
        let data: LiveMessage;
        try {
          data = JSON.parse(message.data);
        } catch {
          return;
        }
        if (data.type === "host") {
          // Bound the cost of sorting a full day of fleet samples on busy streams.
          if (Date.now() - lastPulse >= 15_000) {
            mark("pulse");
            lastPulse = Date.now();
          }
          mark("hosts");
          mark("overview");
          // Snapshots of the host changed: the fleet wide views read them. The views computed from
          // alerts are left alone; a report that changes an alert announces it separately.
          for (const view of ["hunt", "network", "exposure", "processes", "posture", "sessions", "drift", "accounts", "maintenance", "agent-status", "software"]) {
            mark("fleet", view);
          }
          mark("workbench", "tags");
          if (data.host_id) mark("host", data.host_id);
          if (data.host_id && data.sample) {
            const detail: LiveSample = {
              host_id: data.host_id,
              point: { ...data.sample, t: new Date(data.sample.t).getTime() },
              host: data.host,
            };
            window.dispatchEvent(new CustomEvent(SAMPLE_EVENT, { detail }));
          }
        } else if (data.type === "alert") {
          mark("alerts");
          mark("overview");
          mark("hosts");
          mark("fleet");
          mark("mitre");
          mark("rules");
          mark("report");
          mark("cases");
          mark("workbench");
          mark("alert");
          mark("sla");
          mark("executive");
          mark("automation", "rules");
          if (data.host_id) mark("host", data.host_id);
          if (data.alert) window.dispatchEvent(new CustomEvent(ALERT_EVENT, { detail: data.alert }));
        } else if (data.type === "events") {
          mark("events");
          // Alerts that open or close by themselves are written as events too.
          mark("alerts");
          mark("mitre");
          mark("rules");
          mark("fleet", "risk");
          mark("fleet", "response");
          mark("fleet", "auth");
          mark("fleet", "rule-activity");
          mark("fleet", "event-rate");
          mark("alert");
          if (data.items?.length) window.dispatchEvent(new CustomEvent(EVENTS_EVENT, { detail: data.items }));
          if (data.host_id) mark("host", data.host_id);
        }
      };
      socket.onclose = () => {
        setConnected(false);
        if (!closed) retry = window.setTimeout(connect, RECONNECT_MS);
      };
    };
    connect();

    return () => {
      closed = true;
      window.clearInterval(flush);
      window.clearTimeout(retry);
      socket?.close();
    };
  }, [enabled, queryClient]);

  return connected;
}
