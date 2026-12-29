import { useQuery } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { OncallCard } from "../components/Team";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, Stat, StatusBadge } from "../components/ui";
import type { Severity } from "../lib/api";
import { categoryLabel, formatDateTime, formatNumber, SEVERITY_LABEL } from "../lib/format";
import { workbenchApi, type Handover } from "../lib/workbenchApi";
import { CaseStatusBadge } from "./Cases";
import "./Workbench.css";

const SHIFTS = [
  { value: 8, label: "8 saat" },
  { value: 12, label: "12 saat" },
  { value: 24, label: "24 saat" },
];

const bySeverity = (counts: Partial<Record<Severity, number>>) =>
  (Object.keys(SEVERITY_LABEL) as Severity[])
    .filter((severity) => counts[severity])
    .map((severity) => `${SEVERITY_LABEL[severity]}: ${counts[severity]}`)
    .join(" · ");

function Report({ data }: { data: Handover }) {
  const { alerts, hosts, events } = data;
  return (
    <div className="stack">
      <div className="muted">
        {formatDateTime(data.start)} - {formatDateTime(data.end)}
      </div>
      <div className="grid cols-4">
        <Stat label="Açılan uyarı" value={formatNumber(alerts.opened)} foot={bySeverity(alerts.opened_by_severity) || undefined} />
        <Stat label="İncelemeye alınan" value={formatNumber(alerts.acknowledged)} />
        <Stat
          label="Kapatılan"
          value={formatNumber(alerts.resolved)}
          foot={`Operatör ${alerts.resolved_by_operator} · Sistem ${alerts.resolved_by_system}`}
        />
        <Stat label="Açık kalan" value={formatNumber(alerts.open_total)} foot="Şu an etkin" />
      </div>

      <Card
        title="Devreden uyarılar"
        note={alerts.open_total > alerts.still_open.length ? `En öncelikli ${alerts.still_open.length} uyarı` : undefined}
        flush
      >
        {alerts.still_open.length === 0 ? (
          <Empty title="Etkin uyarı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Uyarı</th>
                  <th>Bilgisayar</th>
                  <th>Önem</th>
                  <th>Durum</th>
                  <th>Son görülme</th>
                </tr>
              </thead>
              <tbody>
                {alerts.still_open.map((alert) => (
                  <tr key={alert.id}>
                    <td className="wb-wrap">
                      <Link to={`/alerts/${alert.id}/report`}>{alert.title}</Link>
                    </td>
                    <td>
                      <Link to={`/hosts/${alert.host_id}`}>{alert.hostname ?? alert.host_id}</Link>
                    </td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="num">{formatDateTime(alert.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="grid cols-2">
        <Card title="Bilgisayarlar" note={`${hosts.online} / ${hosts.total} çevrimiçi`}>
          <h3 className="field-label">Bağlantısı kesilenler</h3>
          {hosts.went_offline.length === 0 ? (
            <p className="muted">Bu vardiyada kesilip hâlâ dönmeyen bilgisayar yok.</p>
          ) : (
            <ul className="wb-notes">
              {hosts.went_offline.map((host) => (
                <li key={host.alert_id}>
                  <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                  <span className="cell-sub"> · {formatDateTime(host.since)}</span>
                </li>
              ))}
            </ul>
          )}
          <h3 className="field-label">Yeni kaydolanlar</h3>
          {hosts.new.length === 0 ? (
            <p className="muted">Yeni bilgisayar yok.</p>
          ) : (
            <ul className="wb-notes">
              {hosts.new.map((host) => (
                <li key={host.host_id}>
                  <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                  <span className="cell-sub"> · {formatDateTime(host.enrolled_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Operatörler" flush>
          {data.operators.length === 0 ? (
            <Empty title="Operatör işlemi yok" />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Kullanıcı</th>
                    <th className="right">İnceleme</th>
                    <th className="right">Kapatma</th>
                    <th className="right">Not</th>
                  </tr>
                </thead>
                <tbody>
                  {data.operators.map((row) => (
                    <tr key={row.username}>
                      <td>{row.username}</td>
                      <td className="right num">{row.acknowledged}</td>
                      <td className="right num">{row.resolved}</td>
                      <td className="right num">{row.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card title="Vardiya notları">
        {data.notes.length === 0 ? (
          <Empty title="Bu vardiyada uyarı notu yazılmadı" />
        ) : (
          <ul className="wb-notes">
            {data.notes.map((note) => (
              <li key={note.id}>
                <div className="cell-sub">
                  {note.username} · {formatDateTime(note.ts)} · <Link to={`/alerts/${note.alert_id}/report`}>{note.title}</Link>{" "}
                  · {note.hostname}
                </div>
                <div className="wb-prose" style={{ marginBottom: 0 }}>{note.text}</div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <div className="grid cols-2">
        <Card title="Açık vakalar" flush>
          {data.cases.length === 0 ? (
            <Empty title="Açık vaka yok" />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Vaka</th>
                    <th>Önem</th>
                    <th>Durum</th>
                    <th>Sorumlu</th>
                  </tr>
                </thead>
                <tbody>
                  {data.cases.map((item) => (
                    <tr key={item.id}>
                      <td className="wb-wrap">
                        <Link to={`/cases/${item.id}`}>{item.title}</Link>
                      </td>
                      <td>
                        <SeverityBadge severity={item.severity} />
                      </td>
                      <td>
                        <CaseStatusBadge status={item.status} />
                      </td>
                      <td>{item.owner ?? "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Olaylar" note={`${formatNumber(events.total)} kayıt`}>
          {events.total === 0 ? (
            <Empty title="Bu vardiyada olay yok" />
          ) : (
            <>
              <p>{bySeverity(events.by_severity)}</p>
              <dl className="dl">
                {events.top_categories.map((item) => (
                  <div key={item.category} style={{ display: "contents" }}>
                    <dt>{categoryLabel(item.category)}</dt>
                    <dd className="num">{formatNumber(item.count)}</dd>
                  </div>
                ))}
              </dl>
            </>
          )}
        </Card>
      </div>
      <div className="report-foot muted">Oluşturulma: {formatDateTime(data.generated_at)}</div>
    </div>
  );
}

export function HandoverPage() {
  const [hours, setHours] = useState(8);
  const report = useQuery({
    queryKey: ["workbench", "handover", hours],
    queryFn: () => workbenchApi.handover(hours),
    refetchInterval: 60_000,
  });

  return (
    <>
      <PageHeader
        title="Vardiya Devri"
        subtitle="Son vardiyada ne oldu, ne açık kaldı ve kim ne yaptı."
        actions={
          <>
            <Segmented value={hours} options={SHIFTS} onChange={setHours} />
            <button className="btn primary" onClick={() => window.print()} disabled={!report.data}>
              <Printer size={15} /> Yazdır / PDF
            </button>
          </>
        }
      />
      <div style={{ marginBottom: 16 }}>
        <OncallCard />
      </div>
      <ErrorNotice error={report.error} />
      {report.data ? <Report data={report.data} /> : report.isLoading && <Loading />}
    </>
  );
}
