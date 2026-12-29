import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { formatDateTime, formatNumber, formatRelative } from "../lib/format";
import { collectorLabel } from "../lib/respond";
import { getAgentStatus } from "../lib/respondApi";
import { Card, Empty, ErrorNotice, Loading, StateBadge } from "./ui";

/** Which collectors of the agent work: a failing one means the computer is not watched in that area. */
export function HostAgentStatus({ hostId }: { hostId: string }) {
  const query = useQuery({
    queryKey: ["host", hostId, "agent-status"],
    queryFn: () => getAgentStatus(hostId),
    refetchInterval: 60_000,
  });
  const status = query.data?.status;
  const collectors = Object.entries(status?.collectors ?? {}).sort(
    ([a, left], [b, right]) => Number(left.ok) - Number(right.ok) || collectorLabel(a).localeCompare(collectorLabel(b), "tr"),
  );
  const failing = collectors.filter(([, collector]) => !collector.ok).length;
  // Folded while everything works; a failing collector opens the list until the user decides otherwise.
  const [choice, setChoice] = useState<boolean | null>(null);
  const open = choice ?? failing > 0;
  return (
    <Card
      className="no-print host-agent-status"
      title="Ajan Durumu"
      note={query.data?.ts ? `Ajanın son bildirimi ${formatRelative(query.data.ts)}` : undefined}
      actions={
        status && (
          <div className="row">
            <span className="badge">
              <span className={`dot ${failing ? "critical" : collectors.length ? "good" : "info"}`} />
              {collectors.length - failing} / {collectors.length} toplayıcı çalışıyor
            </span>
            <button className="btn small" aria-expanded={open} onClick={() => setChoice(!open)}>
              {open ? "Gizle" : "Ayrıntılar"}
            </button>
          </div>
        )
      }
      flush
    >
      <ErrorNotice error={query.error} />
      {query.isLoading ? (
        <Loading />
      ) : !status ? (
        !query.error && <Empty title="Ajan durum bilgisi bildirmedi">Durum bilgisi ajanın güncel sürümüyle gönderilir.</Empty>
      ) : (
        <>
          {open && <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Toplayıcı</th>
                  <th>Durum</th>
                  <th>Son çalışma</th>
                  <th>Hata</th>
                </tr>
              </thead>
              <tbody>
                {collectors.map(([name, collector]) => (
                  <tr key={name}>
                    <td>{collectorLabel(name)}</td>
                    <td>
                      <StateBadge value={collector.ok} on="Çalışıyor" off="Hata" />
                    </td>
                    <td className="num">{formatDateTime(collector.at)}</td>
                    <td className="mono" style={{ overflowWrap: "anywhere" }}>
                      {collector.error ?? "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>}
          <div className="pagination">
            <span>
              Gönderilmeyi bekleyen olay: <b className="num">{formatNumber(status.queued_events)}</b> · Bırakılan olay:{" "}
              <b className="num">{formatNumber(status.dropped_events)}</b>
              {status.log_collection === false && " · Sistem günlüğü toplama kapalı"}
            </span>
          </div>
        </>
      )}
    </Card>
  );
}
