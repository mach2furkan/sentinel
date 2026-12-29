import type { HostSummary } from "../lib/api";
import { formatDateTime, formatPercent } from "../lib/format";
import { HostStatus, RiskBadge } from "./ui";

export function downloadHosts(rows: HostSummary[], updatedAt: number) {
  const snapshot = { fetched_at: new Date(updatedAt).toISOString(), hosts: rows };
  const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot, null, 2)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `sentinel-hosts-${updatedAt}.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function HostComparison({ hosts, clear }: { hosts: HostSummary[]; clear: () => void }) {
  const metrics = [
    ["İşlemci", "cpu"],
    ["Bellek", "mem"],
    ["Disk", "disk"],
  ] as const;
  return (
    <section aria-label="Bilgisayar karşılaştırması" style={{ background: "var(--primary-soft)" }}>
      <div className="toolbar">
        <strong>Karşılaştırma · {hosts.length}/4</strong>
        <span className="muted">{hosts.length < 2 ? "En az iki bilgisayar seçin." : "Çevrimdışı cihazlarda anlık kullanım gösterilmez."}</span>
        <span className="toolbar-spacer" />
        <button className="btn" onClick={clear}>Seçimi temizle</button>
      </div>
      {hosts.length >= 2 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Ölçüm</th>{hosts.map(h => <th key={h.id}>{h.display_name}<div className="cell-sub">{h.hostname}</div></th>)}</tr></thead>
            <tbody>
              <tr><th>Durum</th>{hosts.map(h => <td key={h.id}><HostStatus status={h.status} /></td>)}</tr>
              <tr><th>Risk</th>{hosts.map(h => <td key={h.id}><RiskBadge score={h.risk_score} /></td>)}</tr>
              <tr><th>Açık uyarılar</th>{hosts.map(h => <td key={h.id}>{h.open_alerts}</td>)}</tr>
              {metrics.map(([label, field]) => {
                const values = hosts.map(h => h.status === "online" ? h[field] : null);
                const valid = values.filter((n): n is number => n != null);
                const spread = valid.length >= 2 ? Math.max(...valid) - Math.min(...valid) : null;
                return <tr key={field}>
                  <th>{label}{spread != null && <div className="cell-sub">Fark {spread.toFixed(1)} puan</div>}</th>
                  {values.map((value, index) => <td key={hosts[index].id}>{formatPercent(value, 1)}</td>)}
                </tr>;
              })}
              <tr><th>Son veri</th>{hosts.map(h => <td key={h.id}>{formatDateTime(h.last_seen)}</td>)}</tr>
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
