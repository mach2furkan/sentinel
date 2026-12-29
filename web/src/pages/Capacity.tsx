import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, Meter, PageHeader, Segmented, Stat } from "../components/ui";
import { api, type Availability, type Capacity, type CapacityTrend } from "../lib/api";
import { formatBytes, formatDateTime, formatDayTime, formatDuration, formatNumber, formatPercent } from "../lib/format";
import { availabilityTone, formatDays } from "../lib/ops";
import "./Ops.css";

type View = "availability" | "capacity";
const VIEWS: { value: View; label: string }[] = [
  { value: "availability", label: "Erişilebilirlik" },
  { value: "capacity", label: "Kapasite tahmini" },
];
const HOURS = [
  { value: 24, label: "24 saat" },
  { value: 72, label: "3 gün" },
  { value: 168, label: "7 gün" },
  { value: 336, label: "14 gün" },
];
const DAYS = [
  { value: 1, label: "1 gün" },
  { value: 7, label: "7 gün" },
  { value: 14, label: "14 gün" },
  { value: 30, label: "30 gün" },
];

function AvailabilityView() {
  const [hours, setHours] = useState(24);
  const query = useQuery({
    queryKey: ["fleet", "availability", hours],
    queryFn: () => api.get<Availability>(`/fleet/availability?hours=${hours}`),
    refetchInterval: 60_000,
  });
  const data = query.data;
  if (query.error) return <ErrorNotice error={query.error} />;
  if (!data) return <Loading />;

  const start = new Date(data.start).getTime();
  const span = data.bucket_seconds * 1000;
  const known = data.hosts.filter((host) => host.availability !== null);
  const below = known.filter((host) => (host.availability ?? 100) < 99).length;
  const down = known.reduce((sum, host) => sum + host.down_seconds, 0);

  return (
    <div className="stack">
      <div className="row-between">
        <Segmented value={hours} options={HOURS} onChange={setHours} />
        <span className="muted">Güncelleme {formatDateTime(data.generated_at)}</span>
      </div>
      <div className="grid cols-3 ops-stats">
        <Stat label="Filo erişilebilirliği" value={data.fleet === null ? "—" : formatPercent(data.fleet, 2)} foot="Bilgisayarların ortalaması" />
        <Stat label="%99'un altında" value={`${below} / ${known.length}`} foot="Bilgisayar" />
        <Stat label="Toplam sessiz süre" value={formatDuration(down)} foot="Tüm bilgisayarların toplamı" />
      </div>
      <Card
        title="Bilgisayar başına erişilebilirlik"
        note={`Dönem ${data.slot_seconds} saniyelik dilimlere bölünür; bu, sunucunun bir bilgisayarı çevrimdışı saydığı sessizlik süresidir. En az bir ölçüm gelen dilim çalışıyor sayılır. Bilgisayarın kaydından önceki dilimler hesaba katılmaz.`}
      >
        {data.hosts.length === 0 ? (
          <Empty title="Kayıtlı bilgisayar yok" />
        ) : (
          <>
            {data.hosts.map((host) => (
              <div className="avail-row" key={host.host_id}>
                <Link to={`/hosts/${host.host_id}`} className="avail-name truncate">
                  {host.name}
                </Link>
                <div className="avail-strip" role="img" aria-label={`${host.name} erişilebilirlik şeridi`}>
                  {host.buckets.map((ratio, index) => (
                    <i
                      key={index}
                      className={`tone-${availabilityTone(ratio)}`}
                      title={`${formatDayTime(start + index * span)} – ${formatDayTime(start + (index + 1) * span)}: ${
                        ratio === null ? "kayıt öncesi" : formatPercent(ratio * 100, 0)
                      }`}
                    />
                  ))}
                </div>
                <span className="avail-value num">{host.availability === null ? "—" : formatPercent(host.availability, 2)}</span>
                <span className="avail-down num muted">
                  {host.down_seconds > 0 ? `${formatDuration(host.down_seconds)} sessiz` : "kesintisiz"}
                </span>
              </div>
            ))}
            <div className="ops-legend">
              <span><i className="tone-good" /> Tam</span>
              <span><i className="tone-warn" /> Kısmen</span>
              <span><i className="tone-crit" /> Veri yok</span>
              <span><i className="tone-none" /> Kayıt öncesi</span>
              <span>Her kutu {formatDuration(data.bucket_seconds)}</span>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

function Change({ trend }: { trend: CapacityTrend }) {
  if (trend.per_day === null) return <span className="muted">—</span>;
  const sign = trend.per_day > 0 ? "+" : "";
  return (
    <span className="num" title={trend.r2 === null ? undefined : `Doğruya uyum (R²): ${formatNumber(trend.r2, 2)}`}>
      {sign}
      {formatNumber(trend.per_day, 2)} puan/gün
    </span>
  );
}

function CapacityView() {
  const [days, setDays] = useState(7);
  const query = useQuery({
    queryKey: ["fleet", "capacity", days],
    queryFn: () => api.get<Capacity>(`/fleet/capacity?days=${days}`),
    refetchInterval: 120_000,
  });
  const data = query.data;
  if (query.error) return <ErrorNotice error={query.error} />;
  if (!data) return <Loading />;

  const within = (limit: number) =>
    data.hosts.filter((host) => host.disk.days_to_full !== null && host.disk.days_to_full <= limit).length;
  const fullest = data.hosts.reduce<number | null>(
    (max, host) => (host.disk.current !== null && (max === null || host.disk.current > max) ? host.disk.current : max),
    null,
  );

  return (
    <div className="stack">
      <div className="row-between">
        <Segmented value={days} options={DAYS} onChange={setDays} />
        <span className="muted">Güncelleme {formatDateTime(data.generated_at)}</span>
      </div>
      <div className="grid cols-3 ops-stats">
        <Stat label="7 gün içinde dolacak disk" value={within(7)} foot="Bilgisayar" />
        <Stat label="30 gün içinde dolacak disk" value={within(30)} foot="Bilgisayar" />
        <Stat label="En dolu disk" value={formatPercent(fullest)} foot={`Uyarı eşiği ${formatPercent(data.disk_limit)}`} />
      </div>
      <Card
        title="Disk ve bellek eğilimi"
        note={`Seçilen dönemde kaydedilen ölçümlere doğru uydurulur; eğim günlük değişimdir. Disk için en dolu birimin yüzdesi izlenir. En az 30 ölçüm ve 3 saatlik veri yoksa tahmin yapılmaz.`}
        flush
      >
        {data.hosts.length === 0 ? (
          <Empty title="Kayıtlı bilgisayar yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Bilgisayar</th>
                  <th>Disk</th>
                  <th>Disk değişimi</th>
                  <th>Eşiğe ({formatPercent(data.disk_limit)})</th>
                  <th>Dolmasına</th>
                  <th>Bellek</th>
                  <th>Bellek değişimi</th>
                  <th className="right">Veri</th>
                </tr>
              </thead>
              <tbody>
                {data.hosts.map((host) => {
                  const soon = host.disk.days_to_full !== null && host.disk.days_to_full <= 7;
                  return (
                    <tr key={host.host_id}>
                      <td>
                        <Link to={`/hosts/${host.host_id}`} className="cell-title">
                          {host.name}
                        </Link>
                        <div className="cell-sub">
                          {host.disks.map((disk) => `${disk.mount} ${formatBytes(disk.total - disk.used)} boş`).join(" · ") || "Disk bilgisi yok"}
                        </div>
                      </td>
                      <td>
                        <Meter value={host.disk.current} />
                      </td>
                      <td>{host.enough ? <Change trend={host.disk} /> : <span className="muted">Yetersiz veri</span>}</td>
                      <td className="num">{host.enough ? formatDays(host.disk.days_to_warn) : "—"}</td>
                      <td className="num">
                        {host.enough ? (
                          <span className={soon ? "ops-urgent" : undefined}>{formatDays(host.disk.days_to_full)}</span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>
                        <Meter value={host.mem.current} />
                      </td>
                      <td>{host.enough ? <Change trend={host.mem} /> : <span className="muted">—</span>}</td>
                      <td className="right num cell-sub">
                        {formatNumber(host.samples)} ölçüm · {formatNumber(host.span_hours, 1)} sa
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

export function CapacityPage() {
  const [view, setView] = useState<View>("availability");
  return (
    <>
      <PageHeader
        title="Kapasite ve Erişilebilirlik"
        subtitle="Ajanların kaydedilen ölçümlerinden: hangi bilgisayar ne kadar süre veri gönderdi, hangi disk ne zaman dolacak."
        actions={<Segmented value={view} options={VIEWS} onChange={setView} />}
      />
      {view === "availability" ? <AvailabilityView /> : <CapacityView />}
    </>
  );
}
