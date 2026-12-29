import { Printer } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { EvidenceChart, NoteList, useEvidence } from "../components/AlertEvidence";
import { Guide } from "../components/Governance";
import { Details, Empty, ErrorNotice, Loading, MitreList, PageHeader, SeverityBadge, StatusBadge } from "../components/ui";
import { useAuth } from "../lib/auth";
import { categoryLabel, formatDateTime, formatDuration, SEVERITY_LABEL } from "../lib/format";
import { RESOLUTION_LABEL } from "../lib/governance";

/** One alert written up as a report that can be printed or saved as a PDF. */
export function IncidentReportPage() {
  const { id = "" } = useParams();
  const { user } = useAuth();
  const evidence = useEvidence(Number(id));
  const data = evidence.data;
  if (evidence.error) return <ErrorNotice error={evidence.error} />;
  if (!data) return <Loading />;
  const { alert, rule, metric } = data;
  const end = alert.resolved_at ?? alert.last_seen;
  const seconds = (new Date(end).getTime() - new Date(alert.first_seen).getTime()) / 1000;

  return (
    <div className="report">
      <PageHeader
        title={`Olay Raporu: ${alert.title}`}
        subtitle={`${alert.hostname ?? alert.host_id} · ${categoryLabel(alert.category)} · Uyarı #${alert.id}`}
        actions={
          <button className="btn primary no-print" onClick={() => window.print()}>
            <Printer size={15} /> Yazdır / PDF
          </button>
        }
      />
      <section className="card report-section">
        <div className="row" style={{ marginBottom: 12 }}>
          <SeverityBadge severity={alert.severity} />
          <StatusBadge status={alert.status} />
        </div>
        <p>{alert.description}</p>
        <dl className="dl">
          <dt>Bilgisayar</dt>
          <dd>
            <Link to={`/hosts/${alert.host_id}`}>{alert.hostname ?? alert.host_id}</Link>
          </dd>
          <dt>Kural</dt>
          <dd className="mono">{alert.rule_key}</dd>
          <dt>İlk görülme</dt>
          <dd className="num">{formatDateTime(alert.first_seen)}</dd>
          <dt>Son görülme</dt>
          <dd className="num">{formatDateTime(alert.last_seen)}</dd>
          <dt>{alert.resolved_at ? "Açık kaldığı süre" : "Koşulun sürdüğü süre"}</dt>
          <dd className="num">{formatDuration(seconds)}</dd>
          <dt>Tekrar sayısı</dt>
          <dd className="num">{alert.count}</dd>
          <dt>İncelemeye alan</dt>
          <dd>{alert.acknowledged_by ? `${alert.acknowledged_by}, ${formatDateTime(alert.acknowledged_at)}` : "-"}</dd>
          <dt>Kapatan</dt>
          <dd>{alert.resolved_at ? `${alert.resolved_by}, ${formatDateTime(alert.resolved_at)}` : "Uyarı hâlâ etkin"}</dd>
          {alert.resolution && (
            <>
              <dt>Kapanış nedeni</dt>
              <dd>{RESOLUTION_LABEL[alert.resolution]}</dd>
            </>
          )}
        </dl>
      </section>

      {rule && (
        <section className="card report-section">
          <h2>Kural ve Saldırı Tekniği</h2>
          <p>
            <b>{rule.title}.</b> {rule.description}
          </p>
          {rule.tactics.length > 0 && <p className="muted">ATT&amp;CK taktiği: {rule.tactics.map((tactic) => tactic.name).join(", ")}</p>}
          <MitreList items={alert.mitre} />
        </section>
      )}

      <section className="card report-section">
        <h2>Kanıt</h2>
        {metric ? (
          <>
            <p className="muted">
              {metric.label}: ajanın bildirdiği ölçümler.
              {metric.threshold === null ? " Bu kural sabit bir eşiğe değil, bilgisayarın kendi olağan seviyesine bakar." : " Kesikli çizgi kuralın eşiğidir."}
            </p>
            <EvidenceChart metric={metric} height={220} />
          </>
        ) : (
          <p className="muted">Bu kural tek bir ölçüme değil, ajanın bildirdiği kayda bakar.</p>
        )}
        <h3>Teknik Ayrıntılar</h3>
        <Details data={alert.details} />
      </section>

      <section className="card report-section">
        <h2>Olay Akışı</h2>
        <p className="muted">
          {formatDateTime(data.window.start)} ile {formatDateTime(data.window.end)} arasında bu bilgisayarda kaydedilenler
        </p>
        {data.events.length === 0 ? (
          <Empty title="Bu aralıkta olay kaydı yok" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Önem</th>
                <th>Tür</th>
                <th>Olay</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((event) => (
                <tr key={event.id}>
                  <td className="num">{formatDateTime(event.ts)}</td>
                  <td>{SEVERITY_LABEL[event.severity] ?? event.severity}</td>
                  <td>{categoryLabel(event.category)}</td>
                  <td>{event.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card report-section">
        <h2>Aynı Aralıktaki Diğer Uyarılar</h2>
        {data.related.length === 0 ? (
          <p className="muted">Bu bilgisayarda aynı aralıkta başka uyarı yok.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Uyarı</th>
                <th>Önem</th>
                <th>İlk görülme</th>
                <th>Durum</th>
              </tr>
            </thead>
            <tbody>
              {data.related.map((item) => (
                <tr key={item.id}>
                  <td>{item.title}</td>
                  <td>{SEVERITY_LABEL[item.severity]}</td>
                  <td className="num">{formatDateTime(item.first_seen)}</td>
                  <td>
                    <StatusBadge status={item.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {data.playbook && (
        <section className="card report-section">
          <h2>Müdahale Kılavuzu: {data.playbook.title}</h2>
          <Guide playbook={data.playbook} />
        </section>
      )}

      <section className="card report-section">
        <h2>İnceleme Notları</h2>
        <NoteList notes={data.notes} />
      </section>

      <p className="muted report-foot">
        Rapor {formatDateTime(Date.now())} tarihinde {user?.full_name || user?.username} tarafından Sentinel kayıtlarından üretildi.
      </p>
    </div>
  );
}
