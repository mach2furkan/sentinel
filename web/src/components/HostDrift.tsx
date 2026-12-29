import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type HostDrift, type HostSessions, type ListeningPort, type StartupEntry } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime, formatRelative } from "../lib/format";
import { SessionList } from "../pages/Changes";
import { Card, Empty, ErrorNotice, Loading } from "./ui";

function Group<T>(props: { title: string; items: T[]; render: (item: T) => ReactNode }) {
  if (props.items.length === 0) return null;
  return (
    <div className="drift-group">
      <div className="section-title">
        {props.title} · {props.items.length}
      </div>
      <ul>
        {props.items.map((item, index) => (
          <li key={index}>{props.render(item)}</li>
        ))}
      </ul>
    </div>
  );
}

const port = (item: ListeningPort) => (
  <>
    <span className="mono">
      {item.protocol} {item.ip || "*"}:{item.port}
    </span>
    {item.process && <span className="muted"> · {item.process}</span>}
  </>
);
const startup = (item: StartupEntry) => (
  <>
    <b>{item.name || "(adsız)"}</b>
    <div className="mono muted" style={{ overflowWrap: "anywhere" }}>
      {item.command || item.location}
    </div>
  </>
);

/** The host against the state recorded as normal, and who is signed in to it. */
export function HostDriftPanel({ hostId }: { hostId: string }) {
  const { isAdmin } = useAuth();
  const queryClient = useQueryClient();
  const drift = useQuery({
    queryKey: ["host", hostId, "drift"],
    queryFn: () => api.get<HostDrift>(`/hosts/${hostId}/drift`),
    refetchInterval: 30_000,
  });
  const sessions = useQuery({
    queryKey: ["host", hostId, "sessions"],
    queryFn: () => api.get<HostSessions>(`/hosts/${hostId}/sessions`),
    refetchInterval: 30_000,
  });
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["host", hostId, "drift"] });
    queryClient.invalidateQueries({ queryKey: ["fleet", "drift"] });
  };
  const save = useMutation({ mutationFn: () => api.put(`/hosts/${hostId}/baseline`, {}), onSuccess: refresh });
  const remove = useMutation({ mutationFn: () => api.delete(`/hosts/${hostId}/baseline`), onSuccess: refresh });

  const data = drift.data;
  const result = data?.drift;
  const confirmSave = () => {
    if (!data?.baseline || window.confirm("Kayıtlı temel durum, bilgisayarın şu anki durumuyla değiştirilsin mi?")) save.mutate();
  };

  return (
    <div className="stack">
      <Card
        title="Temel durum sapması"
        note="Bilgisayarın şu an bildirdiği dinleme portları, başlangıç öğeleri ve programlar, olağan kabul edilen durumla karşılaştırılır. Ajan en çok kaynak kullanan süreçleri gönderdiğinden programlar yalnızca yeni görülenler olarak listelenir."
        actions={
          isAdmin && (
            <div className="row no-print">
              <button className="btn primary small" disabled={save.isPending || !data?.reported_at} onClick={confirmSave}>
                {data?.baseline ? "Şu anki durumla güncelle" : "Şu anki durumu temel al"}
              </button>
              {data?.baseline && (
                <button
                  className="btn danger small"
                  disabled={remove.isPending}
                  onClick={() => window.confirm("Temel durum silinsin mi?") && remove.mutate()}
                >
                  Sil
                </button>
              )}
            </div>
          )
        }
      >
        <ErrorNotice error={drift.error ?? save.error ?? remove.error} />
        {!data && !drift.error && <Loading />}
        {data && !data.baseline && (
          <Empty title="Temel durum kaydedilmemiş">
            {data.reported_at
              ? isAdmin
                ? "Bilgisayarın şu anki durumunu olağan kabul ediyorsanız temel alın; sonraki farklar burada listelenir."
                : "Temel durumu bir yönetici kaydedebilir."
              : "Bilgisayar henüz süreç, bağlantı veya güvenlik verisi göndermedi."}
          </Empty>
        )}
        {data?.baseline && result && (
          <>
            <div className="cell-sub">
              Temel durum {formatDateTime(data.baseline.ts)} · {data.baseline.created_by} · {data.baseline.counts.listening} port,{" "}
              {data.baseline.counts.startup} başlangıç öğesi, {data.baseline.counts.programs} program · Son bildirim{" "}
              {formatRelative(data.reported_at)}
            </div>
            <div className="cell-sub">
              Temel durum dışındaki portlar ve başlangıç öğeleri uyarı olarak da açılır.{" "}
              <Link to={`/hosts/${hostId}?tab=alerts`}>Bilgisayarın uyarıları</Link>
            </div>
            {result.total === 0 ? (
              <Empty title="Fark yok">Bilgisayar, kaydedilen temel durumla aynı.</Empty>
            ) : (
              <div className="drift-groups">
                <Group title="Yeni dinleme portları" items={result.listening_added} render={port} />
                <Group title="Kapanan dinleme portları" items={result.listening_removed} render={port} />
                <Group title="Yeni başlangıç öğeleri" items={result.startup_added} render={startup} />
                <Group title="Kaldırılan başlangıç öğeleri" items={result.startup_removed} render={startup} />
                <Group title="Temel durumda görülmeyen programlar" items={result.programs_added} render={(name) => <span className="mono">{name}</span>} />
              </div>
            )}
          </>
        )}
      </Card>
      <Card title="Etkin oturumlar" note={sessions.data?.ts ? `Ajanın son bildirimi ${formatRelative(sessions.data.ts)}` : undefined}>
        <ErrorNotice error={sessions.error} />
        {sessions.data?.sessions == null ? (
          <Empty title="Oturum bilgisi yok">Oturumlar ajanın güncel sürümüyle bildirilir.</Empty>
        ) : sessions.data.sessions.length === 0 ? (
          <Empty title="Açık oturum yok" />
        ) : (
          <SessionList sessions={sessions.data.sessions} />
        )}
      </Card>
    </div>
  );
}
