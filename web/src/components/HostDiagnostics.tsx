import { useState } from "react";
import type { MetricPoint } from "../lib/api";
import { formatDateTime, formatNumber, formatPercent, formatRate } from "../lib/format";
import { Card } from "./ui";
import "./HostDiagnostics.css";

function valid(value: number | null): value is number {
  return value !== null && Number.isFinite(value) && value >= 0;
}

function mean(values: number[]) {
  return values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
}

function Trend({ label, before, after }: {
  label: string;
  before: (number | null)[];
  after: (number | null)[];
}) {
  const a = mean(before.filter(valid));
  const b = mean(after.filter(valid));
  const delta = a !== null && b !== null ? b - a : null;
  return (
    <div>
      {label} {formatPercent(a, 1)} → {formatPercent(b, 1)}
      {delta !== null && <strong> ({delta > 0 ? "+" : ""}{formatNumber(delta, 1)} puan)</strong>}
    </div>
  );
}

function Balance({ title, labels, rates }: {
  title: string;
  labels: [string, string];
  rates: [number | null, number | null][];
}) {
  const paired = rates.filter((pair): pair is [number, number] => valid(pair[0]) && valid(pair[1]));
  const a = mean(paired.map(([v]) => v));
  const b = mean(paired.map(([, v]) => v));
  if (a === null || b === null) return <section><h3>{title}</h3>İki yön için ortak ölçüm yok.</section>;
  const share = a + b > 0 ? 100 * a / (a + b) : null;
  return (
    <section>
      <h3>{title}</h3>
      <div>{labels[0]} <strong>{formatRate(a)}</strong> · {labels[1]} <strong>{formatRate(b)}</strong></div>
      {share !== null ? (
        <>
          <div className="hd-track" aria-hidden><div style={{ width: share + "%" }} /></div>
          <div className="hd-shares">
            <span>{labels[0]} {formatPercent(share, 1)}</span>
            <span>{labels[1]} {formatPercent(100 - share, 1)}</span>
          </div>
        </>
      ) : <div>Ölçülen aktarım yok.</div>}
      <small>{paired.length} ortak zaman diliminin ortalaması</small>
    </section>
  );
}

export function HostDiagnostics({ points, minutes }: { points: MetricPoint[]; minutes: number }) {
  const [threshold, setThreshold] = useState(80);
  if (!points.length) return null;
  const midpoint = Date.now() - minutes * 30_000;
  const first = points.filter(p => Date.parse(p.t) < midpoint);
  const second = points.filter(p => Date.parse(p.t) >= midpoint);
  const paired = points.filter(p => valid(p.cpu) && valid(p.mem));
  const pressure = paired.filter(p => p.cpu! >= threshold && p.mem! >= threshold);
  return (
    <Card title="Performans analizi" note={`Son zaman dilimi · ${formatDateTime(points.at(-1)?.t)} · Eksik ölçümler hesaba katılmaz.`}>
      <div className="host-diagnostics">
        <section>
          <h3>Ortalama kullanım eğilimi</h3>
          <Trend label="İşlemci" before={first.map(p => p.cpu)} after={second.map(p => p.cpu)} />
          <Trend label="Bellek" before={first.map(p => p.mem)} after={second.map(p => p.mem)} />
          <small>İlk yarı → ikinci yarı · Ayrım {formatDateTime(midpoint)}</small>
        </section>
        <section>
          <h3>İşlemci ve bellek baskısı</h3>
          <label>Her ikisi de en az{" "}
            <select value={threshold} onChange={e => setThreshold(Number(e.target.value))}>
              {[60, 70, 80, 90, 95].map(v => <option key={v} value={v}>%{v}</option>)}
            </select>
          </label>
          {paired.length ? (
            <div><strong>{formatPercent(100 * pressure.length / paired.length, 1)}</strong> · {pressure.length} / {paired.length} zaman dilimi</div>
          ) : <div>Ortak ölçüm yok.</div>}
          {!!pressure.length && <small>Son eşleşme {formatDateTime(pressure.at(-1)?.t)}</small>}
        </section>
        <Balance title="Ağ trafiğinin yönü" labels={["Gelen", "Giden"]} rates={points.map(p => [p.net_recv_rate, p.net_sent_rate])} />
        <Balance title="Disk işlemlerinin dağılımı" labels={["Okuma", "Yazma"]} rates={points.map(p => [p.disk_read_rate, p.disk_write_rate])} />
      </div>
    </Card>
  );
}
