import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, type ProcessHistory } from "../lib/api";
import { formatDateTime, formatDuration, formatNumber, formatPercent } from "../lib/format";
import { TimeChart, type ChartPoint } from "./Chart";
import { Card, Empty, ErrorNotice, Loading, Segmented } from "./ui";

const RANGES = [
  { value: 60, label: "1 sa" },
  { value: 360, label: "6 sa" },
  { value: 1440, label: "24 sa" },
  { value: 10080, label: "7 gün" },
];
const METRICS: { value: "cpu" | "mem"; label: string }[] = [
  { value: "cpu", label: "İşlemci" },
  { value: "mem", label: "Bellek" },
];
const COLORS = ["var(--series-1)", "var(--series-2)", "var(--series-3)", "var(--series-4)", "var(--series-5)", "var(--series-6)"];

/** Which programs led the host in processor or memory use over time. */
export function HostProcessHistory({ hostId }: { hostId: string }) {
  const [minutes, setMinutes] = useState(60);
  const [metric, setMetric] = useState<"cpu" | "mem">("cpu");
  const query = useQuery({
    queryKey: ["host", hostId, "process-history", minutes, metric],
    queryFn: () => api.get<ProcessHistory>(`/hosts/${hostId}/process-history?minutes=${minutes}&metric=${metric}`),
    refetchInterval: 60_000,
  });
  const data = query.data;
  const series = (data?.names ?? []).map((name, index) => ({ key: `s${index}`, label: name, color: COLORS[index] }));
  const points: ChartPoint[] = (data?.points ?? []).map((point) => {
    const row: ChartPoint = { t: new Date(point.t).getTime() };
    point.values.forEach((value, index) => (row[`s${index}`] = value));
    return row;
  });

  return (
    <div className="stack">
      <div className="row-between">
        <Segmented value={metric} options={METRICS} onChange={setMetric} />
        <Segmented value={minutes} options={RANGES} onChange={setMinutes} />
      </div>
      <ErrorNotice error={query.error} />
      {!data && !query.error && <Loading />}
      {data && data.buckets === 0 && (
        <Empty title="Bu dönemde süreç kaydı yok">
          Sunucu, ajanın süreç bildirimlerinden dakikada birini saklar. İlk kayıt bir sonraki bildirimle oluşur.
        </Empty>
      )}
      {data && data.buckets > 0 && (
        <>
          <Card
            title={metric === "cpu" ? "İşlemciyi en çok kullanan programlar" : "Belleği en çok kullanan programlar"}
            note={`Her nokta ${formatDuration(data.bucket_seconds)} içindeki en yüksek değerdir; aynı programın süreçleri toplanır. Bir program yalnızca önde gelenler arasındayken kaydedilir: çizgideki boşluk, o sırada listenin gerisinde kaldığını gösterir.`}
          >
            <TimeChart points={points} series={series} format={(value) => formatPercent(value, 1)} height={240} />
          </Card>
          <Card title="Dönemin programları" flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Program</th>
                    <th className="right">En yüksek</th>
                    <th>En yüksek olduğu an</th>
                    <th className="right">Ortalama (öndeyken)</th>
                    <th className="right">Önde olduğu dilim</th>
                  </tr>
                </thead>
                <tbody>
                  {data.programs.map((program, index) => (
                    <tr key={program.name}>
                      <td className="cell-title">
                        {index < series.length && <i className="swatch" style={{ background: COLORS[index], marginRight: 8 }} />}
                        {program.name}
                      </td>
                      <td className="right num">{formatPercent(program.peak, 1)}</td>
                      <td className="num">{formatDateTime(program.peak_ts)}</td>
                      <td className="right num">{formatPercent(program.average, 1)}</td>
                      <td className="right num">
                        {formatNumber(program.buckets)} / {formatNumber(data.buckets)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
