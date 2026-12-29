import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { Empty, ErrorNotice, HostStatus, Loading, PageHeader, RiskBadge, SeverityBadge, StatusBadge } from "../components/ui";
import {
  api,
  query,
  type Alert,
  type Connection,
  type HostDetail,
  type HostDrift,
  type HostSessions,
  type ListeningSocket,
  type MetricPoint,
  type Page,
  type Posture,
  type RiskBreakdown,
  type SecurityAudit,
  type Snapshot,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatBytes, formatDateTime, formatNumber, formatPercent, formatRelative } from "../lib/format";
import { summarize } from "../lib/inspect";
import "./Inspect.css";

interface MetricSeries {
  bucket_seconds: number;
  points: MetricPoint[];
}

const DAY_MINUTES = 1440;
const METRIC_ROWS = [
  { key: "cpu", label: "İşlemci" },
  { key: "mem", label: "Bellek" },
  { key: "disk", label: "Disk (en dolu bölüm)" },
];

/** One computer written up as a report that can be printed or saved as a PDF. */
export function HostReportPage() {
  const { hostId = "" } = useParams();
  const { user } = useAuth();
  const host = useReport<HostDetail>(hostId, "detail", `/hosts/${hostId}`);
  const posture = useReport<Posture>(hostId, "posture", `/hosts/${hostId}/posture`);
  const security = useReport<Snapshot<SecurityAudit>>(hostId, "security", `/hosts/${hostId}/security`);
  const risk = useReport<RiskBreakdown>(hostId, "risk", `/hosts/${hostId}/risk`);
  const alerts = useReport<Page<Alert>>(
    hostId,
    "alerts",
    `/alerts${query({ host_id: hostId, status: "active", limit: 100 })}`,
  );
  const metrics = useReport<MetricSeries>(hostId, "metrics", `/hosts/${hostId}/metrics?minutes=${DAY_MINUTES}`);
  const connections = useReport<Snapshot<{ connections: Connection[]; listening: ListeningSocket[] }>>(
    hostId,
    "connections",
    `/hosts/${hostId}/connections`,
  );
  const sessions = useReport<HostSessions>(hostId, "sessions", `/hosts/${hostId}/sessions`);
  const drift = useReport<HostDrift>(hostId, "drift", `/hosts/${hostId}/drift`);

  return (
    <div className="report">
      <PageHeader
        title={host.data ? `Bilgisayar Raporu: ${host.data.display_name || host.data.hostname}` : "Bilgisayar Raporu"}
        subtitle={host.data ? `${host.data.hostname} · ${host.data.ip_address || "IP bilinmiyor"}` : undefined}
        actions={
          <>
            <Link className="btn no-print" to={`/hosts/${hostId}`}>
              Bilgisayar ayrıntısı
            </Link>
            <button className="btn primary no-print" onClick={() => window.print()}>
              <Printer size={15} /> Yazdır / PDF
            </button>
          </>
        }
      />

      <Section title="Kimlik">
        <Part result={host}>
          {(data) => (
            <dl className="dl">
              <dt>Ad</dt>
              <dd>{data.display_name || data.hostname}</dd>
              <dt>Bilgisayar adı</dt>
              <dd className="mono">{data.hostname}</dd>
              <dt>IP adresi</dt>
              <dd className="mono">{data.ip_address || "-"}</dd>
              <dt>İşletim sistemi</dt>
              <dd>{[data.os_name, data.os_version].filter(Boolean).join(" ") || "-"}</dd>
              <dt>İşlemci</dt>
              <dd>{data.cpu_model ? `${data.cpu_model} (${formatNumber(data.cpu_cores)} çekirdek)` : "-"}</dd>
              <dt>Bellek</dt>
              <dd>{formatBytes(data.memory_total)}</dd>
              <dt>Ajan sürümü</dt>
              <dd className="mono">{data.agent_version || "-"}</dd>
              <dt>Kayıt tarihi</dt>
              <dd className="num">{formatDateTime(data.enrolled_at)}</dd>
              <dt>Son görülme</dt>
              <dd className="num">
                {formatDateTime(data.last_seen)} ({formatRelative(data.last_seen)})
              </dd>
              <dt>Durum</dt>
              <dd>
                <HostStatus status={data.status} />
              </dd>
            </dl>
          )}
        </Part>
      </Section>

      <Section title="Risk ve etkin uyarılar">
        <Part result={risk}>
          {(data) => (
            <div className="row" style={{ marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
              <RiskBadge score={data.score} />
              {data.capped && (
                <span className="muted">Ham toplam {formatNumber(data.uncapped)} puan; en fazla 100 olarak gösterilir.</span>
              )}
            </div>
          )}
        </Part>
        <Part result={alerts}>
          {(page) =>
            page.items.length === 0 ? (
              <Empty title="Etkin uyarı yok" />
            ) : (
              <>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Uyarı</th>
                      <th>Önem</th>
                      <th>Durum</th>
                      <th>İlk görülme</th>
                      <th>Son görülme</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((item) => (
                      <tr key={item.id}>
                        <td>{item.title}</td>
                        <td>
                          <SeverityBadge severity={item.severity} />
                        </td>
                        <td>
                          <StatusBadge status={item.status} />
                        </td>
                        <td className="num">{formatDateTime(item.first_seen)}</td>
                        <td className="num">{formatDateTime(item.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {page.total > page.items.length && (
                  <p className="muted">Etkin {formatNumber(page.total)} uyarının ilk {formatNumber(page.items.length)} tanesi gösteriliyor.</p>
                )}
              </>
            )
          }
        </Part>
      </Section>

      <Section title="Güvenlik duruşu">
        <Part result={posture}>
          {(data) =>
            data.score === null ? (
              <Empty title="Veri bildirilmedi">Ajan bu bilgisayar için güvenlik denetimini henüz bildirmedi.</Empty>
            ) : (
              <>
                <p>
                  Puan <b className="num">{formatNumber(data.score)}</b> / 100, not <b>{data.grade ?? "-"}</b>. Geçen denetim{" "}
                  {formatNumber(data.passed)}, başarısız {formatNumber(data.failed)}, bilinmeyen {formatNumber(data.unknown)}.
                </p>
                <Part result={security}>
                  {(snapshot) =>
                    snapshot.ts ? (
                      <p className="muted">Güvenlik denetimi {formatDateTime(snapshot.ts)} tarihinde bildirildi.</p>
                    ) : (
                      <Empty title="Veri bildirilmedi" />
                    )
                  }
                </Part>
                <h3>Başarısız denetimler</h3>
                {data.checks.filter((check) => check.status === "fail").length === 0 ? (
                  <p className="muted">Başarısız denetim yok.</p>
                ) : (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Denetim</th>
                        <th>Not</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.checks
                        .filter((check) => check.status === "fail")
                        .map((check) => (
                          <tr key={check.key}>
                            <td>{check.title}</td>
                            <td>{check.note}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                )}
              </>
            )
          }
        </Part>
      </Section>

      <Section title="Son 24 saat">
        <Part result={metrics}>
          {(data) =>
            data.points.length === 0 ? (
              <Empty title="Veri bildirilmedi">Son 24 saatte ajan ölçüm bildirmedi.</Empty>
            ) : (
              <>
              <p className="muted">
                Değerler {formatNumber(Math.round(data.bucket_seconds / 60))} dakikalık dilimlerin ortalamalarından hesaplanır.
              </p>
              <table className="table">
                <thead>
                  <tr>
                    <th>Ölçüm</th>
                    <th>Ortalama</th>
                    <th>En yüksek dilim ortalaması</th>
                    <th>Zaman dilimi</th>
                  </tr>
                </thead>
                <tbody>
                  {METRIC_ROWS.map((row) => {
                    const stats = summarize(data.points, row.key);
                    return (
                      <tr key={row.key}>
                        <td>{row.label}</td>
                        <td className="num">{stats ? formatPercent(stats.avg, 1) : "-"}</td>
                        <td className="num">{stats ? formatPercent(stats.max, 1) : "-"}</td>
                        <td className="num">{stats ? formatNumber(stats.samples) : "0"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              </>
            )
          }
        </Part>
      </Section>

      <Section title="Dinleme portları">
        <Part result={connections}>
          {(snapshot) =>
            !snapshot.data ? (
              <Empty title="Veri bildirilmedi">Ajan bağlantı bilgisini henüz bildirmedi.</Empty>
            ) : snapshot.data.listening.length === 0 ? (
              <p className="muted">Dinleyen port yok.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Protokol</th>
                    <th>Adres</th>
                    <th>Port</th>
                    <th>Süreç</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshot.data.listening.map((port) => (
                    <tr key={`${port.protocol}-${port.ip}-${port.port}`}>
                      <td>{port.protocol}</td>
                      <td className="mono">{port.ip}</td>
                      <td className="num">{port.port}</td>
                      <td>{port.process || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          }
        </Part>
      </Section>

      <Section title="Etkin oturumlar">
        <Part result={sessions}>
          {(data) =>
            data.sessions === null ? (
              <Empty title="Veri bildirilmedi">Oturumlar ajanın güncel sürümüyle bildirilir.</Empty>
            ) : data.sessions.length === 0 ? (
              <p className="muted">Açık oturum yok.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Kullanıcı</th>
                    <th>Terminal</th>
                    <th>Kaynak</th>
                    <th>Başlangıç</th>
                  </tr>
                </thead>
                <tbody>
                  {data.sessions.map((session, index) => (
                    <tr key={`${session.user}-${session.terminal}-${index}`}>
                      <td>{session.user}</td>
                      <td>{session.terminal || "-"}</td>
                      <td>{session.remote ? `${session.origin || "uzak"} (uzaktan)` : session.origin || "yerel"}</td>
                      <td className="num">
                        {session.started === null ? "-" : formatDateTime(session.started * 1000)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          }
        </Part>
      </Section>

      <Section title="Temel durum sapması">
        <Part result={drift}>
          {(data) => {
            if (!data.baseline) {
              return <Empty title="Temel durum kaydedilmemiş">Bu bilgisayar için referans durum alınmamış.</Empty>;
            }
            if (!data.drift) {
              return <Empty title="Veri bildirilmedi">Ajan referans durumla karşılaştırılacak veriyi henüz bildirmedi.</Empty>;
            }
            const changes: [string, string[]][] = [
              ["Yeni dinleme portları", data.drift.listening_added.map((port) => `${port.ip}:${port.port} ${port.process}`)],
              ["Kapanan dinleme portları", data.drift.listening_removed.map((port) => `${port.ip}:${port.port} ${port.process}`)],
              ["Yeni başlangıç öğeleri", data.drift.startup_added.map((item) => item.name)],
              ["Kaldırılan başlangıç öğeleri", data.drift.startup_removed.map((item) => item.name)],
              ["Yeni programlar", data.drift.programs_added],
            ];
            return (
              <>
                <p className="muted">
                  Referans durum {formatDateTime(data.baseline.ts)} tarihinde {data.baseline.created_by} tarafından alındı.
                  {data.reported_at ? ` Son bildirim ${formatDateTime(data.reported_at)}.` : ""}
                </p>
                {data.drift.total === 0 ? (
                  <p>Referans durumdan sapma yok.</p>
                ) : (
                  <dl className="dl">
                    {changes
                      .filter(([, names]) => names.length > 0)
                      .map(([label, names]) => (
                        <div key={label} style={{ display: "contents" }}>
                          <dt>{label}</dt>
                          <dd>
                            {formatNumber(names.length)}: {names.slice(0, 20).join(", ")}
                            {names.length > 20 ? " …" : ""}
                          </dd>
                        </div>
                      ))}
                  </dl>
                )}
              </>
            );
          }}
        </Part>
      </Section>

      <p className="muted report-foot">
        Rapor {formatDateTime(Date.now())} tarihinde {user?.full_name || user?.username} tarafından oluşturuldu.
      </p>
    </div>
  );
}

/** Each part of the report asks the server for its own data, so one failure leaves the rest readable. */
function useReport<T>(hostId: string, name: string, path: string): UseQueryResult<T> {
  return useQuery({
    queryKey: ["host", hostId, "report", name],
    queryFn: () => api.get<T>(path),
    enabled: Boolean(hostId),
  });
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="card report-section">
      <h2>{title}</h2>
      {children}
    </section>
  );
}

/** Loading, failure and a missing answer are three different states; the last one reads "Veri bildirilmedi". */
function Part<T>({ result, children }: { result: UseQueryResult<T>; children: (data: T) => ReactNode }) {
  if (result.error) return <ErrorNotice error={result.error} />;
  if (result.isLoading) return <Loading />;
  if (result.data === undefined) return <Empty title="Veri bildirilmedi" />;
  return <>{children(result.data)}</>;
}
