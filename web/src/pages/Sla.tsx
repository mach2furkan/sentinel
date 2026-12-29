import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { ResponseTrend } from "../components/Estate";
import { Share } from "../components/Governance";
import { Card, Drawer, Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, Stat } from "../components/ui";
import { useAuth } from "../lib/auth";
import { formatDateTime, formatDuration, formatNumber, formatPercent, SEVERITY_LABEL } from "../lib/format";
import { minutesText, RESOLUTION_LABEL } from "../lib/governance";
import { governanceApi, type SlaReport, type SlaTargets } from "../lib/governanceApi";
import type { CaseSeverity } from "../lib/workbenchApi";

function TargetDrawer({ report, onClose }: { report: SlaReport; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState<SlaTargets>(() => Object.fromEntries(report.severities.map((row) => [row.severity, row.target])) as SlaTargets);
  const save = useMutation({
    mutationFn: () => governanceApi.saveSla(form),
    onSuccess: async () => {
      await Promise.all([["sla"], ["executive"]].map((queryKey) => client.invalidateQueries({ queryKey })));
      onClose();
    },
  });
  const set = (severity: CaseSeverity, key: "ack" | "resolve", value: string) =>
    setForm({ ...form, [severity]: { ...form[severity], [key]: Number(value) } });
  return (
    <Drawer
      title="Müdahale Hedefleri"
      subtitle="Süreler dakika olarak, uyarının açıldığı andan başlar"
      onClose={onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="sla-form" disabled={save.isPending}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="sla-form"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        {report.severities.map(({ severity }) => (
          <div key={severity}>
            <div className="section-title">{SEVERITY_LABEL[severity]}</div>
            <div className="grid cols-2">
              {(["ack", "resolve"] as const).map((key) => (
                <label className="field" key={key}>
                  <span className="field-label">{key === "ack" ? "İncelemeye alma" : "Kapatma"}</span>
                  <input className="input" type="number" min={1} max={525600} required value={form[severity][key] || ""} onChange={(event) => set(severity, key, event.target.value)} />
                  <span className="field-hint">{minutesText(form[severity][key])}</span>
                </label>
              ))}
            </div>
          </div>
        ))}
      </form>
    </Drawer>
  );
}

function Breaches({ report }: { report: SlaReport }) {
  return (
    <Card title="Hedefi Aşan Etkin Uyarılar" note={report.breach_count > report.breaches.length ? `İlk ${report.breaches.length} uyarı gösteriliyor` : undefined} flush>
      {report.breaches.length === 0 ? (
        <Empty title="Hedefi aşan uyarı yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Uyarı</th>
                <th>Bilgisayar</th>
                <th>Önem</th>
                <th>Beklenen işlem</th>
                <th>Son zaman</th>
                <th>Gecikme</th>
                <th>Sorumlu</th>
              </tr>
            </thead>
            <tbody>
              {report.breaches.map((item) => (
                <tr key={item.alert_id}>
                  <td className="cell-title">
                    <Link to={`/alerts/${item.alert_id}/report`}>{item.title}</Link>
                  </td>
                  <td>
                    <Link to={`/hosts/${item.host_id}`}>{item.hostname}</Link>
                  </td>
                  <td>
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td>{item.stage === "ack" ? "İncelemeye alma" : "Kapatma"}</td>
                  <td className="num">{formatDateTime(item.due)}</td>
                  <td className="num ops-urgent">{formatDuration(item.overdue_seconds)}</td>
                  <td>{item.assigned_to ?? <span className="muted">Atanmamış</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Quality() {
  const quality = useQuery({ queryKey: ["sla", "quality"], queryFn: () => governanceApi.quality(90) });
  const data = quality.data;
  return (
    <Card
      title="Kural İsabeti"
      note={
        data
          ? `Son 90 günde kapatılan ${formatNumber(data.judged + data.unjudged)} uyarıdan ${formatNumber(data.judged)} tanesine neden yazıldı`
          : "Uyarılar kapatılırken seçilen nedenlerden hesaplanır"
      }
      flush
    >
      <ErrorNotice error={quality.error} />
      {quality.isLoading ? (
        <Loading />
      ) : !data?.rules.length ? (
        !quality.error && <Empty title="Henüz değerlendirme yok">Uyarıları kapatırken neden seçildikçe kuralların isabeti burada görünür.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kural</th>
                <th>İsabet</th>
                <th className="right">{RESOLUTION_LABEL.true_positive}</th>
                <th className="right">{RESOLUTION_LABEL.false_positive}</th>
                <th className="right">{RESOLUTION_LABEL.expected}</th>
                <th className="right">Nedensiz</th>
              </tr>
            </thead>
            <tbody>
              {data.rules.map((rule) => (
                <tr key={rule.rule_key}>
                  <td>
                    <div className="cell-title">
                      {rule.title}{" "}
                      {rule.noisy && (
                        <span className="badge" title="Çoğunlukla gürültü üretiyor: eşiğini yükseltin, profil tanımlayın veya susturun">
                          <span className="dot medium" /> Gürültülü
                        </span>
                      )}
                    </div>
                    <div className="cell-sub mono">{rule.rule_key}</div>
                  </td>
                  <td>{rule.precision === null ? <span className="muted">-</span> : <Share value={rule.precision} />}</td>
                  <td className="right num">{rule.true_positive}</td>
                  <td className="right num">{rule.false_positive}</td>
                  <td className="right num">{rule.expected}</td>
                  <td className="right num">{rule.unjudged}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function SlaPage() {
  const { isAdmin } = useAuth();
  const [days, setDays] = useState(30);
  const [editing, setEditing] = useState(false);
  const report = useQuery({
    queryKey: ["sla", days],
    queryFn: () => governanceApi.sla(days),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  });
  const data = report.data;
  return (
    <>
      <PageHeader
        title="Müdahale Hedefleri"
        subtitle="Uyarıların hedeflenen sürede ele alınıp alınmadığı ve kuralların isabeti"
        actions={
          <>
            <Segmented value={days} options={[7, 30, 90].map((value) => ({ value, label: `${value} gün` }))} onChange={setDays} />
            {isAdmin && (
              <button className="btn" disabled={!data} onClick={() => setEditing(true)}>
                Hedefleri Düzenle
              </button>
            )}
          </>
        }
      />
      <ErrorNotice error={report.error} />
      {!data ? (
        !report.error && <Loading />
      ) : (
        <div className="stack">
          <div className="grid cols-4">
            <Stat label="Sürede incelemeye alınan" value={formatPercent(data.totals.ack.share)} foot={`${data.totals.ack.met} zamanında, ${data.totals.ack.missed} geç`} />
            <Stat label="Sürede kapatılan" value={formatPercent(data.totals.resolve.share)} foot={`${data.totals.resolve.met} zamanında, ${data.totals.resolve.missed} geç`} />
            <Stat label="Şu anda hedefi aşan" value={formatNumber(data.breach_count)} />
            <Stat label="Değerlendirilen uyarı" value={formatNumber(data.severities.reduce((sum, row) => sum + row.alerts, 0))} foot={data.truncated ? "En yeni kayıtlar" : `Son ${data.days} gün ve etkin olanlar`} />
          </div>
          <Card title="Önem Derecesine Göre" flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Önem</th>
                    <th className="right">Uyarı</th>
                    <th>İnceleme hedefi</th>
                    <th>Sürede incelenen</th>
                    <th>Kapatma hedefi</th>
                    <th>Sürede kapatılan</th>
                  </tr>
                </thead>
                <tbody>
                  {data.severities.map((row) => (
                    <tr key={row.severity}>
                      <td>
                        <SeverityBadge severity={row.severity} />
                      </td>
                      <td className="right num">{formatNumber(row.alerts)}</td>
                      <td className="num">{minutesText(row.target.ack)}</td>
                      <td>
                        <Share value={row.ack_share} />
                      </td>
                      <td className="num">{minutesText(row.target.resolve)}</td>
                      <td>
                        <Share value={row.resolve_share} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Breaches report={data} />
          <ResponseTrend />
          <Quality />
        </div>
      )}
      {editing && data && <TargetDrawer report={data} onClose={() => setEditing(false)} />}
    </>
  );
}
