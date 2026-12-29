import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertDrawer } from "../components/AlertsPanel";
import { BarChart, TimeChart, type ChartPoint } from "../components/Chart";
import { Card, Empty, ErrorNotice, HostStatus, Loading, Meter, PageHeader, RiskBadge, Stat } from "../components/ui";
import { api, type Alert, type FleetPosture, type Overview, type ResponseMetrics, type RiskTrend } from "../lib/api";
import {
  categoryLabel,
  formatDuration,
  formatNumber,
  formatPercent,
  formatRelative,
  formatTime,
  SEVERITY_LABEL,
} from "../lib/format";

const FLEET_SERIES = [
  { key: "cpu", label: "İşlemci", color: "var(--series-1)" },
  { key: "mem", label: "Bellek", color: "var(--series-2)" },
];
const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const RISK_SERIES = [
  { key: "highest", label: "En yüksek risk", color: "var(--critical)" },
  { key: "average", label: "Ortalama risk", color: "var(--series-1)" },
];
const GRADES = ["A", "B", "C", "D", "F"] as const;

/** Fleet risk of the last day, the hardening score of the fleet and how fast alerts are handled. */
function SecurityPulse() {
  const trend = useQuery({ queryKey: ["fleet", "risk"], queryFn: () => api.get<RiskTrend>("/fleet/risk-trend?hours=24"), refetchInterval: 60_000 });
  const posture = useQuery({ queryKey: ["fleet", "posture"], queryFn: () => api.get<FleetPosture>("/fleet/posture"), refetchInterval: 60_000 });
  const response = useQuery({ queryKey: ["fleet", "response"], queryFn: () => api.get<ResponseMetrics>("/fleet/response?days=7"), refetchInterval: 60_000 });

  const points = useMemo<ChartPoint[]>(
    () => (trend.data?.points ?? []).map((point) => ({ t: new Date(point.t).getTime(), highest: point.highest, average: point.average })),
    [trend.data],
  );
  const scores = posture.data;
  const times = response.data;
  const graded = Math.max(1, scores?.evaluated ?? 0);

  return (
    <>
      <div className="grid split">
        <Card title="Risk Eğilimi" note="Uyarıların açılma ve kapanma zamanlarından hesaplanır, son 24 saat">
          <TimeChart points={points} series={RISK_SERIES} format={(value) => formatNumber(value)} max={100} height={210} area />
        </Card>
        <Card
          title="Filo Güvenlik Duruş Puanı"
          note={scores ? `${scores.evaluated} / ${scores.hosts} bilgisayar değerlendirildi` : undefined}
          actions={
            scores?.average != null && (
              <span className="badge">
                <span className={`dot ${scores.average >= 75 ? "good" : scores.average >= 60 ? "medium" : "critical"}`} />
                {scores.grade} · {scores.average} / 100
              </span>
            )
          }
        >
          {!scores || scores.average === null ? (
            <div className="muted">Ajanların ilk güvenlik denetimi bekleniyor.</div>
          ) : (
            <div className="stack" style={{ gap: 12 }}>
              <div className="grade-bar" aria-label="Harf notu dağılımı">
                {GRADES.filter((grade) => scores.grades[grade] > 0).map((grade) => (
                  <span key={grade} className={`grade-${grade}`} style={{ flex: scores.grades[grade] / graded }} title={`${grade}: ${scores.grades[grade]} bilgisayar`}>
                    {grade} · {scores.grades[grade]}
                  </span>
                ))}
              </div>
              {scores.failing.length === 0 ? (
                <div className="muted">Tüm bilgisayarlar okunabilen denetimlerin tamamını geçiyor.</div>
              ) : (
                scores.failing.slice(0, 4).map((check) => (
                  <div key={check.key}>
                    <div className="row-between" style={{ marginBottom: 5 }}>
                      <span>
                        <span className="muted">Sağlanmıyor: </span>
                        {check.title}
                      </span>
                      <b className="num">{check.hosts} bilgisayar</b>
                    </div>
                    <div className="meter-track">
                      <div className="meter-fill" style={{ width: `${(check.hosts / graded) * 100}%`, background: "var(--critical)" }} />
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </Card>
      </div>
      <div className="grid cols-4">
        <Stat
          label="Ortanca İncelemeye Alma"
          value={formatDuration(times?.acknowledge.median_seconds)}
          foot={`Son 7 gün, ${times?.acknowledge.count ?? 0} uyarı`}
        />
        <Stat
          label="Ortanca Kapatma"
          value={formatDuration(times?.resolve.median_seconds)}
          foot={`Yönetici ${times?.closed_by_operator ?? 0}, kendiliğinden ${times?.closed_by_system ?? 0}`}
        />
        <Stat label="Bekleyen Uyarı" value={formatNumber(times?.waiting)} foot={`${times?.waiting_over_day ?? 0} tanesi 24 saatten eski`} />
        <Stat label="En Eski Bekleyen" value={formatDuration(times?.oldest_waiting_seconds)} foot="İncelenmemiş açık uyarı" />
      </div>
    </>
  );
}

export function OverviewPage() {
  const navigate = useNavigate();
  const [selected, setSelected] = useState<Alert | null>(null);
  const { data, error, isLoading } = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<Overview>("/overview"),
    refetchInterval: 30_000,
  });

  const fleet = useMemo<ChartPoint[]>(
    () => (data?.fleet ?? []).map((point) => ({ t: new Date(point.t).getTime(), cpu: point.cpu, mem: point.mem })),
    [data?.fleet],
  );

  const hourly = useMemo(() => {
    const counts = new Map((data?.events_by_hour ?? []).map((row) => [new Date(row.t).getTime(), row.count]));
    const end = Math.floor(Date.now() / 3_600_000) * 3_600_000;
    return Array.from({ length: 24 }, (_, index) => {
      const t = end - (23 - index) * 3_600_000;
      return { t, value: counts.get(t) ?? 0 };
    });
  }, [data?.events_by_hour]);

  if (isLoading) return <Loading />;
  if (!data) return <ErrorNotice error={error} />;

  const maxCategory = Math.max(1, ...data.alerts.by_category.map((item) => item.count));

  return (
    <>
      <PageHeader title="Genel Bakış" subtitle="İzlenen tüm bilgisayarların anlık performans ve güvenlik durumu" />

      <div className="stack">
        <div className="grid cols-5">
          <Stat
            label="İzlenen Bilgisayar"
            value={formatNumber(data.hosts.total)}
            foot={`${data.hosts.online} çevrimiçi, ${data.hosts.offline} çevrimdışı`}
          />
          <Stat
            label="Etkin Uyarı"
            value={formatNumber(data.alerts.total)}
            foot={`${data.alerts.by_severity.critical} kritik, ${data.alerts.by_severity.high} yüksek`}
          />
          <Stat label="Ortalama İşlemci" value={formatPercent(data.avg_cpu)} foot="Çevrimiçi bilgisayarlar" />
          <Stat label="Ortalama Bellek" value={formatPercent(data.avg_mem)} foot="Çevrimiçi bilgisayarlar" />
          <Stat label="Olay Kaydı" value={formatNumber(data.events_24h)} foot="Son 24 saat" />
        </div>

        <div className="grid split">
          <Card title="Ortalama Kaynak Kullanımı" note="Tüm bilgisayarlar, son 1 saat">
            <TimeChart points={fleet} series={FLEET_SERIES} format={(v) => formatPercent(v)} max={100} height={230} />
          </Card>
          <Card title="Önem Derecesine Göre Etkin Uyarılar">
            <div className="stack" style={{ gap: 14 }}>
              {SEVERITIES.map((severity) => {
                const count = data.alerts.by_severity[severity];
                return (
                  <div key={severity}>
                    <div className="row-between" style={{ marginBottom: 5 }}>
                      <span className="row">
                        <span className={`dot ${severity}`} />
                        {SEVERITY_LABEL[severity]}
                      </span>
                      <b className="num">{count}</b>
                    </div>
                    <div className="meter-track">
                      <div
                        className="meter-fill"
                        style={{
                          width: `${data.alerts.total ? (count / data.alerts.total) * 100 : 0}%`,
                          background: "var(--text-secondary)",
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>

        <SecurityPulse />

        <div className="grid split">
          <Card
            title="Öncelikli Uyarılar"
            flush
            actions={
              <Link to="/alerts" className="card-note">
                Tümünü görüntüle
              </Link>
            }
          >
            {data.recent_alerts.length === 0 ? (
              <Empty title="Etkin uyarı yok">İzlenen bilgisayarlarda müdahale gerektiren bir durum bulunmuyor.</Empty>
            ) : (
              data.recent_alerts.slice(0, 6).map((alert) => (
                <div
                  key={alert.id}
                  className="alert-item"
                  style={{ cursor: "pointer" }}
                  onClick={() => setSelected(alert)}
                >
                  <span className={`sev-bar ${alert.severity}`} />
                  <div className="alert-body">
                    <div className="alert-title truncate">{alert.title}</div>
                    <div className="alert-meta truncate">
                      {alert.hostname} | {categoryLabel(alert.category)} | {SEVERITY_LABEL[alert.severity]}
                    </div>
                  </div>
                  <span className="alert-meta num" style={{ whiteSpace: "nowrap" }}>
                    {formatRelative(alert.last_seen)}
                  </span>
                </div>
              ))
            )}
          </Card>
          <Card title="Kategoriye Göre Etkin Uyarılar">
            {data.alerts.by_category.length === 0 ? (
              <div className="muted">Etkin uyarı bulunmuyor.</div>
            ) : (
              <div className="stack" style={{ gap: 14 }}>
                {data.alerts.by_category.map((item) => (
                  <div key={item.category}>
                    <div className="row-between" style={{ marginBottom: 5 }}>
                      <span>{categoryLabel(item.category)}</span>
                      <b className="num">{item.count}</b>
                    </div>
                    <div className="meter-track">
                      <div className="meter-fill" style={{ width: `${(item.count / maxCategory) * 100}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>

        <div className="grid split">
          <Card title="En Yüksek Riskli Bilgisayarlar" flush>
            {data.top_risk.length === 0 ? (
              <Empty title="Kayıtlı bilgisayar yok">
                Ajan kurulumu için <Link to="/settings">Ayarlar</Link> sayfasını kullanın.
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Bilgisayar</th>
                      <th>Durum</th>
                      <th>Risk</th>
                      <th>İşlemci</th>
                      <th>Bellek</th>
                      <th className="right">Açık Uyarı</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_risk.map((host) => (
                      <tr key={host.id} className="clickable" onClick={() => navigate(`/hosts/${host.id}`)}>
                        <td>
                          <div className="cell-title">{host.display_name}</div>
                          <div className="cell-sub">{host.ip_address}</div>
                        </td>
                        <td>
                          <HostStatus status={host.status} />
                        </td>
                        <td>
                          <RiskBadge score={host.risk_score} />
                        </td>
                        <td>
                          <Meter value={host.status === "online" ? host.cpu : null} />
                        </td>
                        <td>
                          <Meter value={host.status === "online" ? host.mem : null} />
                        </td>
                        <td className="right num">{host.open_alerts}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <Card title="Olay Kayıtları" note="Saatlik dağılım, son 24 saat">
            <BarChart bars={hourly} label="Olay sayısı" formatTick={formatTime} height={210} />
          </Card>
        </div>
      </div>

      {selected && <AlertDrawer alert={selected} onClose={() => setSelected(null)} />}
    </>
  );
}
