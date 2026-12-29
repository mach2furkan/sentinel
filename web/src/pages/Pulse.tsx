import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { formatDateTime, formatNumber, formatPercent, formatRate } from "../lib/format";
import "./Pulse.css";

type Metric = "cpu_p95" | "mem_p95" | "read_peak" | "write_peak" | "sent_peak" | "recv_peak" | "max_gap_s" | "gaps";
type Host = Record<Metric, number | null> & {
  host_id: string;
  name: string;
  samples: number;
  last_ts: string | null;
};
type Snapshot = { generated_at: string; hours: number; hosts: Host[] };
type Analysis = { title: string; note: string; columns: [Metric, Metric] };
const analyses: Analysis[] = [
  { title: "Kaynak kullanımı · P95", note: "Ölçümlerin 95. yüzdelik değeri, kısa süreli sıçramaların etkisini azaltır.", columns: ["cpu_p95", "mem_p95"] },
  { title: "Disk hızları", note: "Dönem içindeki en yüksek okuma ve yazma hızları ayrı ayrı ölçülür.", columns: ["read_peak", "write_peak"] },
  { title: "Ağ trafiği", note: "Gelen ve giden trafiğin en yüksek hızları farklı anlara ait olabilir.", columns: ["recv_peak", "sent_peak"] },
  { title: "Ölçüm aralıkları", note: "Ardışık iki örnek arasında 60 saniyeyi aşan aralıklar boşluk sayılır. En az iki örnek gerekir.", columns: ["max_gap_s", "gaps"] },
];
const labels: Record<Metric, string> = {
  cpu_p95: "CPU", mem_p95: "Bellek", read_peak: "Okuma", write_peak: "Yazma",
  recv_peak: "Gelen", sent_peak: "Giden", max_gap_s: "En uzun ara", gaps: "Boşluk sayısı",
};

function value(host: Host, key: Metric) {
  if (!host.samples || (host.samples < 2 && (key === "max_gap_s" || key === "gaps"))) return null;
  return host[key];
}

function display(key: Metric, n: number | null) {
  if (n == null) return "—";
  if (key === "max_gap_s") return formatNumber(n, 1) + " sn";
  if (key === "gaps") return formatNumber(n);
  return key.endsWith("p95") ? formatPercent(n, 1) : formatRate(n);
}

function Ranking({ hosts, analysis }: { hosts: Host[]; analysis: Analysis }) {
  const { title, note, columns } = analysis;
  const [sort, setSort] = useState(columns[0]);
  const [expanded, setExpanded] = useState(false);
  const sorted = [...hosts].sort((a, b) => (value(b, sort) ?? -1) - (value(a, sort) ?? -1) || a.name.localeCompare(b.name, "tr"));
  const max = sort.endsWith("p95") ? 100 : value(sorted[0], sort);
  return (
    <Card title={title} note={note}>
      <div className="pulse-controls">
        <span>Azalan sırala</span>
        <Segmented value={sort} options={columns.map(key => ({ value: key, label: labels[key] }))} onChange={setSort} />
      </div>
      {sorted.slice(0, expanded ? undefined : 5).map(host => {
        const n = value(host, sort);
        return (
          <div className="pulse-row" key={host.host_id}>
            <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
            <span className="cell-sub">
              {host.samples ? `${formatNumber(host.samples)} örnek · Son ${formatDateTime(host.last_ts)}` : "Bu dönemde örnek yok"}
            </span>
            {columns.map(key => (
              <span key={key} className={sort === key ? "pulse-selected" : ""}>
                {labels[key]} <strong>{display(key, value(host, key))}</strong>
              </span>
            ))}
            {n != null && <div className="pulse-track" aria-hidden="true">
              <div style={{ width: `${max ? 100 * n / max : 0}%` }} />
            </div>}
          </div>
        );
      })}
      {hosts.length > 5 && <button className="btn small" onClick={() => setExpanded(!expanded)}>
        {expanded ? "İlk 5 bilgisayarı göster" : `Tümünü göster (${hosts.length})`}
      </button>}
    </Card>
  );
}

export function Pulse() {
  const [hours, setHours] = useState(1);
  const [search, setSearch] = useState("");
  const query = useQuery({
    queryKey: ["pulse", hours],
    queryFn: () => api.get<Snapshot>(`/pulse?hours=${hours}`),
    refetchInterval: 30_000,
  });
  const data = query.data;
  const term = search.trim().toLocaleLowerCase("tr");
  const hosts = data?.hosts.filter(host => host.name.toLocaleLowerCase("tr").includes(term)) ?? [];
  return (
    <>
      <PageHeader title="Filo Nabzı" subtitle="Son dönemdeki ajan ölçümleri her 30 saniyede bir yenilenir."
        actions={<Segmented value={hours} onChange={setHours} options={[1, 6, 12, 24].map(value => ({ value, label: value + " saat" }))} />} />
      {query.error && <ErrorNotice error={query.error} />}
      {!data && !query.error && <Loading />}
      {data && <div className="stack">
        <div className="pulse-controls">
          <input type="search" className="input" aria-label="Bilgisayar ara" placeholder="Bilgisayar ara" value={search} onChange={e => setSearch(e.target.value)} />
          <span>{hosts.filter(host => host.samples > 0).length} / {hosts.length} bilgisayardan ölçüm alındı · {query.error ? "Son başarılı sorgu" : "Güncelleme"} {formatDateTime(data.generated_at)}</span>
          <button className="btn small" disabled={query.isFetching} onClick={() => query.refetch()}>{query.isFetching ? "Yenileniyor…" : "Yenile"}</button>
        </div>
        {hosts.length ? <>
          <div className="pulse-grid">
            {analyses.map(analysis => <Ranking key={analysis.title} analysis={analysis} hosts={hosts} />)}
          </div>
          <div className="cell-sub">Çubuklar seçili ölçümü gösterir. Yüzdelerde ölçek 100, diğer ölçümlerde listelenen bilgisayarların en yüksek değeridir. Çizgi (—) yeterli veri olmadığını gösterir.</div>
        </> : <Empty title={term ? "Aramayla eşleşen bilgisayar yok" : "Kayıtlı bilgisayar yok"} />}
      </div>}
    </>
  );
}
