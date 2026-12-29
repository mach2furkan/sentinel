import { useQuery } from "@tanstack/react-query";
import { Download, Printer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, MitreList, PageHeader, RiskBadge, Segmented, Stat } from "../components/ui";
import { api, query, type ReportSummary } from "../lib/api";
import { categoryLabel, formatDateTime, formatNumber, formatPercent } from "../lib/format";

const RANGES = [
  { value: 1, label: "Son 24 saat" },
  { value: 7, label: "Son 7 gün" },
  { value: 30, label: "Son 30 gün" },
];

export function ReportsPage() {
  const [days, setDays] = useState(7);
  const report = useQuery({
    queryKey: ["report", days],
    queryFn: () => api.get<ReportSummary>(`/reports/summary?days=${days}`),
  });

  const hosts = report.data?.hosts ?? [];
  const sum = (key: "alerts_total" | "alerts_critical" | "alerts_high" | "events_total") =>
    hosts.reduce((total, host) => total + host[key], 0);
  const since = report.data?.since;

  return (
    <>
      <PageHeader
        title="Raporlar"
        subtitle={
          report.data
            ? `${formatDateTime(report.data.since)} ile ${formatDateTime(report.data.generated_at)} arası dönem özeti`
            : "Dönemsel güvenlik ve performans özeti"
        }
        actions={
          <>
            <Segmented value={days} onChange={setDays} options={RANGES} />
            <button
              className="btn"
              onClick={() => api.download(`/reports/events.csv${query({ since })}`, "sentinel-olaylar.csv")}
            >
              <Download size={15} /> Olaylar (CSV)
            </button>
            <button className="btn" onClick={() => api.download("/reports/alerts.csv", "sentinel-uyarilar.csv")}>
              <Download size={15} /> Uyarılar (CSV)
            </button>
            <button className="btn primary" onClick={() => window.print()}>
              <Printer size={15} /> Yazdır
            </button>
          </>
        }
      />

      <ErrorNotice error={report.error} />
      {report.isLoading ? (
        <Loading />
      ) : (
        <div className="stack">
          <div className="grid cols-4">
            <Stat label="Bilgisayar" value={formatNumber(hosts.length)} foot="Rapor kapsamındaki kayıtlar" />
            <Stat
              label="Oluşan Uyarı"
              value={formatNumber(sum("alerts_total"))}
              foot={`${sum("alerts_critical")} kritik, ${sum("alerts_high")} yüksek`}
            />
            <Stat label="Olay Kaydı" value={formatNumber(sum("events_total"))} foot="Dönem içinde toplanan" />
            <Stat
              label="En Sık Uyarı Kategorisi"
              value={
                <span style={{ fontSize: 20 }}>
                  {report.data?.alerts_by_category[0] ? categoryLabel(report.data.alerts_by_category[0].category) : "-"}
                </span>
              }
              foot={report.data?.alerts_by_category[0] ? `${report.data.alerts_by_category[0].count} uyarı` : "Uyarı yok"}
            />
          </div>

          <Card title="Bilgisayar Bazında Dönem Özeti" flush>
            {hosts.length === 0 ? (
              <Empty title="Rapor verisi yok" />
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Bilgisayar</th>
                      <th>Risk</th>
                      <th className="right">Ort. İşlemci</th>
                      <th className="right">En Yüksek İşlemci</th>
                      <th className="right">Ort. Bellek</th>
                      <th className="right">En Yüksek Bellek</th>
                      <th className="right">Disk</th>
                      <th className="right">Kritik</th>
                      <th className="right">Yüksek</th>
                      <th className="right">Orta</th>
                      <th className="right">Düşük</th>
                      <th className="right">Olay</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hosts.map((host) => (
                      <tr key={host.host_id}>
                        <td>
                          <Link to={`/hosts/${host.host_id}`} className="cell-title">
                            {host.hostname}
                          </Link>
                          <div className="cell-sub">{host.os_name}</div>
                        </td>
                        <td>
                          <RiskBadge score={host.risk_score} />
                        </td>
                        <td className="right num">{formatPercent(host.avg_cpu, 1)}</td>
                        <td className="right num">{formatPercent(host.max_cpu, 1)}</td>
                        <td className="right num">{formatPercent(host.avg_mem, 1)}</td>
                        <td className="right num">{formatPercent(host.max_mem, 1)}</td>
                        <td className="right num">{formatPercent(host.max_disk)}</td>
                        <td className="right num">{host.alerts_critical}</td>
                        <td className="right num">{host.alerts_high}</td>
                        <td className="right num">{host.alerts_medium}</td>
                        <td className="right num">{host.alerts_low}</td>
                        <td className="right num">{formatNumber(host.events_total)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card title="En Sık Tetiklenen Kurallar" flush>
            {!report.data?.top_rules.length ? (
              <Empty title="Bu dönemde uyarı oluşmadı" />
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Kural</th>
                    <th>Kategori</th>
                    <th>MITRE ATT&amp;CK</th>
                    <th className="right">Uyarı</th>
                    <th className="right">Bilgisayar</th>
                    <th className="right">Tekrar</th>
                  </tr>
                </thead>
                <tbody>
                  {report.data.top_rules.map((rule) => (
                    <tr key={rule.rule_key}>
                      <td>
                        <div className="cell-title">{rule.title}</div>
                        <div className="cell-sub mono">{rule.rule_key}</div>
                      </td>
                      <td>{rule.category ? categoryLabel(rule.category) : "-"}</td>
                      <td>
                        <MitreList items={rule.mitre} />
                      </td>
                      <td className="right num">{rule.alerts}</td>
                      <td className="right num">{rule.hosts}</td>
                      <td className="right num">{formatNumber(rule.occurrences)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>

          <Card title="Kategoriye Göre Uyarı Dağılımı" flush>
            {!report.data?.alerts_by_category.length ? (
              <Empty title="Bu dönemde uyarı oluşmadı" />
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Kategori</th>
                    <th className="right">Uyarı Sayısı</th>
                    <th className="right">Oran</th>
                  </tr>
                </thead>
                <tbody>
                  {report.data.alerts_by_category.map((item) => (
                    <tr key={item.category}>
                      <td>{categoryLabel(item.category)}</td>
                      <td className="right num">{item.count}</td>
                      <td className="right num">{formatPercent((item.count / Math.max(1, sum("alerts_total"))) * 100)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
