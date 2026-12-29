import { useQuery } from "@tanstack/react-query";
import { Maximize2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Empty, ErrorNotice, Loading, PageHeader, Segmented, Stat } from "../components/ui";
import { api, type HostSummary, type RecentReadings } from "../lib/api";
import { formatNumber, formatPercent, formatRate, formatRelative } from "../lib/format";
import { SAMPLE_EVENT, type LiveSample } from "../lib/live";
import { liveValue, loadTone, pushPoint, sparkPath, type LiveMetric, type LivePoint } from "../lib/ops";
import "./Ops.css";

const WINDOW_MINUTES = 10;
const WINDOW_MS = WINDOW_MINUTES * 60_000;
// A host whose last reading is older than this is drawn as silent, whatever the list says.
const SILENT_MS = 90_000;
const SPARK = { width: 220, height: 44 };

type Sort = "load" | "name" | "risk";
const METRICS: { value: LiveMetric; label: string }[] = [
  { value: "cpu", label: "İşlemci" },
  { value: "mem", label: "Bellek" },
  { value: "net", label: "Ağ" },
];
const SORTS: { value: Sort; label: string }[] = [
  { value: "load", label: "Yüke göre" },
  { value: "risk", label: "Riske göre" },
  { value: "name", label: "Ada göre" },
];

function Tile(props: { host: HostSummary; series: LivePoint[]; metric: LiveMetric; scale: number; now: number }) {
  const { host, series, metric, scale, now } = props;
  const last = series[series.length - 1];
  const silent = !last || now - last.t > SILENT_MS;
  const value = silent ? null : liveValue(last, metric);
  const tone = silent ? "none" : metric === "net" ? "good" : loadTone(value);
  const path = sparkPath(series.map((point) => liveValue(point, metric)), SPARK.width, SPARK.height, scale);
  return (
    <Link to={`/hosts/${host.id}`} className={`wall-tile tone-${tone}`}>
      <div className="wall-head">
        <span className={`dot ${silent ? "info" : "good"}`} />
        <span className="wall-name truncate">{host.display_name}</span>
        {host.open_alerts > 0 && <span className="wall-alerts">{host.open_alerts}</span>}
      </div>
      <div className="wall-value num">
        {value === null ? "—" : metric === "net" ? formatRate(value) : formatPercent(value)}
      </div>
      <svg viewBox={`0 0 ${SPARK.width} ${SPARK.height}`} preserveAspectRatio="none" className="wall-spark" aria-hidden="true">
        {path && <path d={path} />}
      </svg>
      <div className="wall-foot num">
        {silent ? (
          <span>Veri yok · son {formatRelative(host.last_seen)}</span>
        ) : (
          <>
            <span>İşl. {formatPercent(last.cpu)}</span>
            <span>Bel. {formatPercent(last.mem)}</span>
            <span>↓ {formatRate(last.recv)}</span>
            <span>↑ {formatRate(last.sent)}</span>
          </>
        )}
      </div>
    </Link>
  );
}

/** Every host as a tile that redraws with each reading its agent sends. */
export function WallPage() {
  const [metric, setMetric] = useState<LiveMetric>("cpu");
  const [sort, setSort] = useState<Sort>("load");
  const [now, setNow] = useState(() => Date.now());
  const buffers = useRef(new Map<string, LivePoint[]>());
  const wall = useRef<HTMLDivElement>(null);

  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api.get<HostSummary[]>("/hosts"), refetchInterval: 30_000 });
  // Outside the keys the live channel invalidates: after this first read the tiles are fed by pushes.
  const seed = useQuery({
    queryKey: ["wall-seed"],
    queryFn: () => api.get<RecentReadings>(`/fleet/recent?minutes=${WINDOW_MINUTES}`),
    staleTime: Infinity,
    gcTime: 0,
  });

  useEffect(() => {
    if (!seed.data) return;
    for (const [hostId, points] of Object.entries(seed.data.hosts)) {
      const stored = points.map((point) => ({ ...point, t: new Date(point.t).getTime() }));
      const live = buffers.current.get(hostId) ?? [];
      const first = live[0]?.t ?? Infinity;
      buffers.current.set(hostId, stored.filter((point) => point.t < first).concat(live));
    }
    setNow(Date.now());
  }, [seed.data]);

  useEffect(() => {
    const onSample = (event: Event) => {
      const { host_id, point } = (event as CustomEvent<LiveSample>).detail;
      buffers.current.set(host_id, pushPoint(buffers.current.get(host_id) ?? [], point, WINDOW_MS));
    };
    window.addEventListener(SAMPLE_EVENT, onSample);
    // Redrawn on a steady beat, not per message: a large fleet reports many times a second.
    const beat = window.setInterval(() => setNow(Date.now()), 1000);
    return () => {
      window.removeEventListener(SAMPLE_EVENT, onSample);
      window.clearInterval(beat);
    };
  }, []);

  const rows = useMemo(() => {
    const list = (hosts.data ?? []).map((host) => {
      const series = buffers.current.get(host.id) ?? [];
      const last = series[series.length - 1];
      const fresh = last && now - last.t <= SILENT_MS ? last : undefined;
      return { host, series, fresh, load: liveValue(fresh, metric) };
    });
    list.sort((a, b) => {
      if (sort === "load") return (b.load ?? -1) - (a.load ?? -1) || a.host.display_name.localeCompare(b.host.display_name, "tr");
      if (sort === "risk") return b.host.risk_score - a.host.risk_score || b.host.open_alerts - a.host.open_alerts;
      return a.host.display_name.localeCompare(b.host.display_name, "tr");
    });
    return list;
  }, [hosts.data, metric, sort, now]);

  const reporting = rows.filter((row) => row.fresh);
  const mean = (key: "cpu" | "mem") => {
    const values = reporting.map((row) => row.fresh![key]).filter((value): value is number => value !== null);
    return values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
  };
  const traffic = (key: "recv" | "sent") => reporting.reduce((sum, row) => sum + (row.fresh![key] ?? 0), 0);
  // Percentages share the 0-100 scale; network lines share the highest rate on the wall.
  const scale =
    metric === "net"
      ? Math.max(1, ...rows.flatMap((row) => row.series.map((point) => liveValue(point, "net") ?? 0)))
      : 100;

  return (
    <>
      <PageHeader
        title="Canlı Duvar"
        subtitle={`Her karo, ajanın gönderdiği her ölçümle yeniden çizilir. Çizgiler son ${WINDOW_MINUTES} dakikayı gösterir.`}
        actions={
          <>
            <Segmented value={metric} options={METRICS} onChange={setMetric} />
            <Segmented value={sort} options={SORTS} onChange={setSort} />
            <button className="btn" onClick={() => wall.current?.requestFullscreen?.()} title="Tam ekran">
              <Maximize2 size={15} /> Tam ekran
            </button>
          </>
        }
      />
      <ErrorNotice error={hosts.error ?? seed.error} />
      {hosts.isLoading ? (
        <Loading />
      ) : rows.length === 0 ? (
        <Empty title="Kayıtlı bilgisayar yok">Ajan kurulan bilgisayarlar burada karo olarak görünür.</Empty>
      ) : (
        <div className="wall stack" ref={wall}>
          <div className="grid cols-4 ops-stats">
            <Stat label="Veri gönderen" value={`${reporting.length} / ${rows.length}`} foot="Son 90 saniyede ölçüm gelen bilgisayarlar" />
            <Stat label="Ortalama işlemci" value={formatPercent(mean("cpu"))} />
            <Stat label="Ortalama bellek" value={formatPercent(mean("mem"))} />
            <Stat label="Toplam ağ" value={`↓ ${formatRate(traffic("recv"))}`} foot={`↑ ${formatRate(traffic("sent"))}`} />
          </div>
          <div className="wall-grid">
            {rows.map((row) => (
              <Tile key={row.host.id} host={row.host} series={row.series} metric={metric} scale={scale} now={now} />
            ))}
          </div>
          <div className="cell-sub">
            {formatNumber(rows.length)} bilgisayar · Yüzdelerde ölçek 100, ağda duvardaki en yüksek hızdır. Kesik çizgi o anda
            ölçüm gelmediğini gösterir.
          </div>
        </div>
      )}
    </>
  );
}
