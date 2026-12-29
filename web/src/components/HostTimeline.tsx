import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, type HostTimeline, type TimelineType } from "../lib/api";
import { formatDateTime, formatDayTime, formatNumber, formatTime } from "../lib/format";
import { Card, Empty, ErrorNotice, Loading, Segmented, Stat } from "./ui";

const RANGES = [
  { value: 6, label: "6 saat" },
  { value: 24, label: "24 saat" },
  { value: 168, label: "7 gün" },
];
const TYPE_LABEL: Record<TimelineType, string> = {
  alert_opened: "Uyarı açıldı",
  alert_acknowledged: "İncelemeye alındı",
  alert_resolved: "Uyarı kapandı",
  note: "İnceleme notu",
  event: "Olay",
};
const LEVELS = ["critical", "high", "medium", "low", "info"] as const;

/** Everything recorded about a host, newest first, with the busy hours visible at a glance. */
export function HostTimelinePanel({ hostId }: { hostId: string }) {
  const [hours, setHours] = useState(24);
  const timeline = useQuery({
    queryKey: ["host", hostId, "timeline", hours],
    queryFn: () => api.get<HostTimeline>(`/hosts/${hostId}/timeline?hours=${hours}`),
    refetchInterval: 30_000,
  });
  const data = timeline.data;
  if (!data) return timeline.error ? <ErrorNotice error={timeline.error} /> : <Loading />;
  const total = (bucket: HostTimeline["buckets"][number]) => LEVELS.reduce((sum, level) => sum + bucket[level], 0);
  const peak = Math.max(1, ...data.buckets.map(total));
  const count = (type: TimelineType) => formatNumber(data.counts[type] ?? 0);

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Açılan uyarı" value={count("alert_opened")} foot={`Son ${hours} saat`} />
        <Stat label="Kapanan uyarı" value={count("alert_resolved")} />
        <Stat label="Olay kaydı" value={count("event")} foot="Düşük ve üzeri önemdekiler" />
        <Stat label="İnceleme notu" value={count("note")} />
      </div>
      <Card title="Saatlere Göre Hareket" note="Uyarı geçişleri, notlar ve olaylar" actions={<Segmented value={hours} onChange={setHours} options={RANGES} />}>
        <div className="hourbars" role="img" aria-label="Saat başına kayıt sayısı">
          {data.buckets.map((bucket) => (
            <div key={bucket.t} className="hourbar" title={`${formatDayTime(bucket.t)}: ${total(bucket)} kayıt`}>
              {LEVELS.map((level) => bucket[level] > 0 && <i key={level} className={`sev-${level}`} style={{ height: `${(bucket[level] / peak) * 100}%` }} />)}
            </div>
          ))}
        </div>
        <div className="row-between muted" style={{ marginTop: 6, fontSize: 12 }}>
          <span>{data.buckets.length > 0 && formatDayTime(data.buckets[0].t)}</span>
          <span>Şimdi</span>
        </div>
      </Card>
      <Card title="Zaman Çizelgesi" note={data.truncated ? `En yeni ${data.items.length} kayıt gösteriliyor` : undefined} flush>
        {data.items.length === 0 ? (
          <Empty title="Bu aralıkta kayıt yok" />
        ) : (
          <ul className="timeline">
            {data.items.map((item, index) => (
              <li key={index}>
                <span className="timeline-time num" title={formatDateTime(item.t)}>
                  {hours > 24 ? formatDayTime(item.t) : formatTime(item.t)}
                </span>
                <span className={`dot ${item.severity}`} />
                <div className="timeline-body">
                  <div>
                    <span className="badge">{TYPE_LABEL[item.type]}</span> <b>{item.title}</b>
                    {item.actor && <span className="muted"> · {item.actor}</span>}
                  </div>
                  {item.detail && <div className="muted">{item.detail}</div>}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
