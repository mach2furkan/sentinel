import { useQuery } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, Stat } from "../components/ui";
import { formatDate, formatNumber, formatPercent } from "../lib/format";
import { changeText, minutesText } from "../lib/governance";
import { governanceApi } from "../lib/governanceApi";
import type { CaseSeverity } from "../lib/workbenchApi";
import "./Governance.css";

function Change({ value }: { value: number | null }) {
  const { text, tone } = changeText(value);
  return <span className={`gv-tone-${tone}`}>{text}</span>;
}

export function ExecutivePage() {
  const [days, setDays] = useState(7);
  const report = useQuery({
    queryKey: ["executive", days],
    queryFn: () => governanceApi.executive(days),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  });
  const data = report.data;
  if (!data) return report.error ? <ErrorNotice error={report.error} /> : <Loading />;
  const most = Math.max(1, ...Object.values(data.current.by_severity));
  return (
    <div className="report" style={{ maxWidth: 1180 }}>
      <PageHeader
        title="Yönetici Özeti"
        subtitle={`${formatDate(data.start)} - ${formatDate(data.end)}`}
        actions={
          <>
            <Segmented value={days} options={[7, 30, 90].map((value) => ({ value, label: `${value} gün` }))} onChange={setDays} />
            <button className="btn primary" onClick={() => window.print()}>
              <Printer size={15} /> Yazdır / PDF
            </button>
          </>
        }
      />
      <ErrorNotice error={report.error} />
      <div className="stack">
        <Card title="Öne Çıkanlar">
          <ul className="gv-highlights">
            {data.highlights.map((item) => (
              <li key={item.text}>
                <span className={`dot ${item.tone}`} />
                {item.text}
              </li>
            ))}
          </ul>
        </Card>
        <div className="grid cols-4">
          <Stat label="Açılan uyarı" value={formatNumber(data.current.opened)} foot={<Change value={data.changes.opened} />} />
          <Stat label="Kapatılan uyarı" value={formatNumber(data.current.closed)} foot={`${data.current.closed_by_people} tanesi ekip tarafından`} />
          <Stat label="İncelemeye alma" value={minutesText(data.current.ack_minutes)} foot={<Change value={data.changes.ack_minutes} />} />
          <Stat label="Kapatma süresi" value={minutesText(data.current.resolve_minutes)} foot={<Change value={data.changes.resolve_minutes} />} />
          <Stat label="Güvenlik duruşu" value={data.posture ?? "-"} unit={data.posture === null ? undefined : "/ 100"} foot={data.grade ? `Not ${data.grade}` : undefined} />
          <Stat label="Sürede ele alınan" value={formatPercent(data.sla_share)} foot={<Link to="/sla">Müdahale hedefleri</Link>} />
          <Stat label="Etkin uyarı" value={formatNumber(data.active)} foot={`${data.open_critical} kritik`} />
          <Stat label="Bilgisayar" value={formatNumber(data.hosts)} foot={data.offline ? `${data.offline} tanesi çevrimdışı` : "Tümü çevrimiçi"} />
        </div>
        <div className="grid cols-2">
          <Card title="Önem Dağılımı" note="Dönem içinde açılan uyarılar">
            <div className="stack" style={{ gap: 10 }}>
              {(Object.entries(data.current.by_severity) as [CaseSeverity, number][]).map(([severity, count]) => (
                <div key={severity} style={{ display: "grid", gridTemplateColumns: "96px 1fr 44px", gap: 12, alignItems: "center" }}>
                  <SeverityBadge severity={severity} />
                  <div className="gv-bar">
                    <i className={`dot ${severity}`} style={{ width: `${(count * 100) / most}%`, height: "100%", borderRadius: 4 }} />
                  </div>
                  <b className="num" style={{ textAlign: "right" }}>
                    {formatNumber(count)}
                  </b>
                </div>
              ))}
            </div>
          </Card>
          <Card title="En Çok Uyarı Üreten Bilgisayarlar" flush>
            {data.top_hosts.length === 0 ? (
              <Empty title="Uyarı yok" />
            ) : (
              <table className="table">
                <tbody>
                  {data.top_hosts.map((host) => (
                    <tr key={host.host_id}>
                      <td>
                        <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                      </td>
                      <td className="right num">
                        {formatNumber(host.alerts)} uyarı{host.critical > 0 && `, ${host.critical} kritik`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </div>
        <Card title="En Sık Görülen Bulgular" flush>
          {data.top_rules.length === 0 ? (
            <Empty title="Bulgu yok" />
          ) : (
            <table className="table">
              <tbody>
                {data.top_rules.map((rule) => (
                  <tr key={rule.rule_key}>
                    <td className="cell-title">{rule.title}</td>
                    <td className="right num">{formatNumber(rule.alerts)} uyarı</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        {!data.comparable && <p className="muted">Karşılaştırma için önceki dönemin tamamında kayıt bulunmalı; sistem o dönemde henüz çalışmıyordu.</p>}
      </div>
    </div>
  );
}
