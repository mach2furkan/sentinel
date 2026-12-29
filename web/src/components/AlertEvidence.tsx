import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, type AlertEvidence, type AlertNote } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatBytes, formatDateTime, formatNumber, formatTimeSeconds } from "../lib/format";
import { TimeChart, type ChartPoint } from "./Chart";
import { EarlierAlerts } from "./Estate";
import { Guide } from "./Governance";
import { ErrorNotice } from "./ui";

export function useEvidence(alertId: number) {
  return useQuery({
    queryKey: ["alert", alertId, "evidence"],
    queryFn: () => api.get<AlertEvidence>(`/alerts/${alertId}/evidence`),
    refetchInterval: 30_000,
  });
}

/** The measured value the rule looked at, with its threshold and the moment the alert opened. */
export function EvidenceChart({ metric, height = 180 }: { metric: NonNullable<AlertEvidence["metric"]>; height?: number }) {
  const points = useMemo<ChartPoint[]>(
    () => metric.points.map((point) => ({ t: new Date(point.t).getTime(), value: point.value })),
    [metric.points],
  );
  const format = (value: number) =>
    metric.unit === "B/s" ? `${formatBytes(value)}/sn` : `${formatNumber(value, value < 10 && value % 1 ? 1 : 0)}${metric.unit ? ` ${metric.unit}` : ""}`;
  const marks = [{ t: new Date(metric.opened).getTime(), label: "Açıldı" }];
  if (metric.closed) marks.push({ t: new Date(metric.closed).getTime(), label: "Kapandı" });
  return (
    <TimeChart
      points={points}
      series={[{ key: "value", label: metric.label, color: "var(--series-1)" }]}
      format={format}
      height={height}
      max={metric.unit === "%" ? 100 : undefined}
      bytes={metric.unit === "B/s"}
      reference={metric.threshold === null ? undefined : { value: metric.threshold, label: `Eşik ${format(metric.threshold)}` }}
      marks={marks}
      area
    />
  );
}

export function NoteList({ notes }: { notes: AlertNote[] }) {
  if (notes.length === 0) return <div className="muted">Henüz inceleme notu yok.</div>;
  return (
    <ul className="notes">
      {notes.map((note) => (
        <li key={note.id}>
          <div className="note-meta">
            <b>{note.username}</b> · <span className="num">{formatDateTime(note.ts)}</span>
          </div>
          <div className="note-text">{note.text}</div>
        </li>
      ))}
    </ul>
  );
}

/** Evidence and investigation notes of an alert, as shown in its drawer. */
export function EvidenceSection({ alertId }: { alertId: number }) {
  const { isAdmin } = useAuth();
  const queryClient = useQueryClient();
  const evidence = useEvidence(alertId);
  const [text, setText] = useState("");
  const add = useMutation({
    mutationFn: () => api.post<AlertNote>(`/alerts/${alertId}/notes`, { text: text.trim() }),
    onSuccess: () => {
      setText("");
      queryClient.invalidateQueries({ queryKey: ["alert", alertId] });
    },
  });
  const data = evidence.data;

  return (
    <>
      <div className="section-title">Kanıt</div>
      <ErrorNotice error={evidence.error} />
      {!data ? (
        <div className="muted">Yükleniyor…</div>
      ) : (
        <>
          {data.metric ? (
            <>
              <div className="muted" style={{ marginBottom: 6 }}>
                {data.metric.label}: ajanın bildirdiği ölçümler, uyarıdan 30 dakika öncesinden başlar
              </div>
              <EvidenceChart metric={data.metric} />
            </>
          ) : (
            <div className="muted">Bu kural tek bir ölçüme değil, bildirilen kayda bakar; ayrıntılar aşağıdadır.</div>
          )}
          <dl className="dl" style={{ marginTop: 10 }}>
            <dt>Aynı aralıktaki olay</dt>
            <dd className="num">{data.events.length}</dd>
            <dt>İlişkili uyarı</dt>
            <dd>{data.related.length === 0 ? "Yok" : data.related.map((item) => item.title).join(", ")}</dd>
          </dl>
          {data.events.length > 0 && (
            <ul className="mini-timeline">
              {data.events.slice(-8).map((event) => (
                <li key={event.id}>
                  <span className={`dot ${event.severity}`} />
                  <span className="num">{formatTimeSeconds(event.ts)}</span>
                  <span className="truncate">{event.message}</span>
                </li>
              ))}
            </ul>
          )}

          {data.playbook && (
            <>
              <div className="section-title">Müdahale Kılavuzu: {data.playbook.title}</div>
              <Guide playbook={data.playbook} />
            </>
          )}

          <EarlierAlerts alertId={alertId} />

          <div className="section-title">İnceleme Notları</div>
          <NoteList notes={data.notes} />
          {isAdmin && (
            <form
              className="stack"
              style={{ gap: 8, marginTop: 10 }}
              onSubmit={(event) => {
                event.preventDefault();
                if (text.trim()) add.mutate();
              }}
            >
              <ErrorNotice error={add.error} />
              <textarea
                className="input"
                rows={3}
                maxLength={2000}
                placeholder="Ne bulundu, ne yapıldı?"
                value={text}
                onChange={(event) => setText(event.target.value)}
                aria-label="İnceleme notu"
              />
              <div>
                <button className="btn" type="submit" disabled={add.isPending || !text.trim()}>
                  Not Ekle
                </button>
              </div>
            </form>
          )}
        </>
      )}
    </>
  );
}
