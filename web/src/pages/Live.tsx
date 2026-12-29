import { useQuery } from "@tanstack/react-query";
import { Pause, Play, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { TimeChart } from "../components/Chart";
import { Card, Empty, ErrorNotice, PageHeader, Segmented, SeverityBadge, Stat } from "../components/ui";
import { api, type EventRate, type EventRow, type Page } from "../lib/api";
import { CATEGORY_LABEL, categoryLabel, formatNumber, formatTimeSeconds } from "../lib/format";
import { EVENTS_EVENT } from "../lib/live";
import { atLeast, mergeNewest } from "../lib/ops";
import "./Ops.css";

const KEEP = 400;
const FRESH_MS = 2500;
const LEVELS = [
  { value: "info", label: "Tümü" },
  { value: "low", label: "Düşük +" },
  { value: "medium", label: "Orta +" },
  { value: "high", label: "Yüksek +" },
];
const RATE_SERIES = [
  { key: "total", label: "Tüm olaylar", color: "var(--series-1)" },
  { key: "urgent", label: "Yüksek ve kritik", color: "var(--series-2)" },
];

/** The events of the fleet as the agents report them, pushed over the live connection. */
export function LivePage() {
  const [items, setItems] = useState<EventRow[]>([]);
  const [paused, setPaused] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const [level, setLevel] = useState("info");
  const [category, setCategory] = useState("");
  const [text, setText] = useState("");
  const [arrived, setArrived] = useState<Record<number, number>>({});
  const held = useRef<EventRow[]>([]);
  const pausedRef = useRef(false);

  // The page starts from what is stored; the key is outside "events" so that pushes do not refetch it.
  const seed = useQuery({
    queryKey: ["live-seed"],
    queryFn: () => api.get<Page<EventRow>>("/events?limit=100"),
    staleTime: Infinity,
    gcTime: 0,
  });
  const rate = useQuery({
    queryKey: ["fleet", "event-rate"],
    queryFn: () => api.get<EventRate>("/fleet/event-rate?minutes=30"),
    refetchInterval: 30_000,
  });

  useEffect(() => {
    if (seed.data) setItems((current) => mergeNewest(current, [...seed.data.items].reverse(), KEEP));
  }, [seed.data]);

  useEffect(() => {
    const onEvents = (event: Event) => {
      const incoming = (event as CustomEvent<EventRow[]>).detail;
      if (pausedRef.current) {
        held.current = held.current.concat(incoming).slice(-KEEP);
        setWaiting(held.current.length);
        return;
      }
      const now = Date.now();
      setItems((current) => mergeNewest(current, incoming, KEEP));
      setArrived((current) => {
        const next: Record<number, number> = {};
        for (const [id, at] of Object.entries(current)) if (now - at < FRESH_MS) next[Number(id)] = at;
        for (const item of incoming) next[item.id] = now;
        return next;
      });
    };
    window.addEventListener(EVENTS_EVENT, onEvents);
    return () => window.removeEventListener(EVENTS_EVENT, onEvents);
  }, []);

  const toggle = () => {
    const next = !paused;
    pausedRef.current = next;
    setPaused(next);
    if (!next) {
      const pending = held.current;
      held.current = [];
      setWaiting(0);
      setItems((current) => mergeNewest(current, pending, KEEP));
    }
  };

  const term = text.trim().toLocaleLowerCase("tr");
  const shown = useMemo(
    () =>
      items.filter(
        (item) =>
          atLeast(item.severity, level) &&
          (!category || item.category === category) &&
          (!term || `${item.message} ${item.hostname ?? ""}`.toLocaleLowerCase("tr").includes(term)),
      ),
    [items, level, category, term],
  );

  const points = rate.data?.points ?? [];
  const lastMinute = points.length > 1 ? points[points.length - 2].total : null;
  const total = points.reduce((sum, point) => sum + point.total, 0);
  const urgent = points.reduce((sum, point) => sum + point.urgent, 0);

  return (
    <>
      <PageHeader
        title="Canlı Akış"
        subtitle="Ajanların bildirdiği olaylar, sunucuya ulaştığı anda bu sayfaya düşer."
        actions={
          <>
            <button className={paused ? "btn primary" : "btn"} onClick={toggle} aria-pressed={paused}>
              {paused ? <Play size={15} /> : <Pause size={15} />}
              {paused ? `Sürdür${waiting ? ` (${formatNumber(waiting)} yeni)` : ""}` : "Duraklat"}
            </button>
            <button className="btn" onClick={() => setItems([])} disabled={!items.length}>
              <Trash2 size={15} /> Temizle
            </button>
          </>
        }
      />
      <div className="stack">
        <div className="grid cols-3 ops-stats">
          <Stat label="Son tam dakika" value={lastMinute === null ? "—" : formatNumber(lastMinute)} unit="olay" />
          <Stat label="Son 30 dakika" value={formatNumber(total)} unit="olay" />
          <Stat label="Yüksek ve kritik · 30 dk" value={formatNumber(urgent)} unit="olay" />
        </div>
        <Card title="Dakikadaki olay sayısı" note="Sunucuya kaydedilen olaylar, dakika dakika. Son dakika henüz tamamlanmamıştır.">
          <ErrorNotice error={rate.error} />
          <TimeChart
            points={points.map((point) => ({ t: new Date(point.t).getTime(), total: point.total, urgent: point.urgent }))}
            series={RATE_SERIES}
            format={(value) => formatNumber(value, Number.isInteger(value) ? 0 : 1)}
            height={150}
            area
          />
        </Card>
        <section className="card">
          <div className="toolbar">
            <input
              className="input"
              type="search"
              placeholder="Mesaj veya bilgisayar"
              aria-label="Akışta ara"
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
            <select className="select" value={category} onChange={(event) => setCategory(event.target.value)} aria-label="Kategori">
              <option value="">Tüm kategoriler</option>
              {Object.entries(CATEGORY_LABEL).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <Segmented value={level} options={LEVELS} onChange={setLevel} />
            <span className="toolbar-spacer" />
            <span className="muted num">
              {formatNumber(shown.length)} / {formatNumber(items.length)} kayıt
            </span>
          </div>
          <ErrorNotice error={seed.error} />
          {shown.length === 0 ? (
            <Empty title={items.length ? "Süzgece uyan olay yok" : "Henüz olay gelmedi"}>
              {items.length ? "Süzgeci gevşetin." : "Ajanlar bir olay bildirdiğinde burada görünür."}
            </Empty>
          ) : (
            <div className="table-wrap ops-stream" aria-live={paused ? "off" : "polite"}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Zaman</th>
                    <th>Önem</th>
                    <th>Bilgisayar</th>
                    <th>Kategori</th>
                    <th>Mesaj</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((item) => (
                    <tr key={item.id} className={arrived[item.id] ? "ops-fresh" : undefined}>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>
                        {formatTimeSeconds(item.ts)}
                      </td>
                      <td>
                        <SeverityBadge severity={item.severity} />
                      </td>
                      <td>
                        <Link to={`/hosts/${item.host_id}`}>{item.hostname}</Link>
                      </td>
                      <td>{categoryLabel(item.category)}</td>
                      <td style={{ overflowWrap: "anywhere" }}>{item.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
