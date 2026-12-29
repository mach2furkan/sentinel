import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, StatusBadge } from "../components/ui";
import { api, query, type Alert, type EventRow, type Page, type Severity } from "../lib/api";
import { categoryLabel, formatDateTime, formatNumber, SEVERITY_LABEL } from "../lib/format";
import { contextWindow, formatOffset, overlapsWindow } from "../lib/inspect";
import { atLeast } from "../lib/ops";
import "./Inspect.css";

const MINUTES = [1, 5, 15, 60].map((value) => ({ value, label: `±${value} dk` }));
const MINIMUMS: Severity[] = ["info", "low", "medium", "high", "critical"];
const EVENT_LIMIT = 500;

/** What else happened on one computer around a focused event, oldest first. */
export function EventContextPage() {
  const [params] = useSearchParams();
  const host = params.get("host") ?? "";
  const ts = params.get("ts") ?? "";
  const focusId = Number(params.get("id"));
  const [minutes, setMinutes] = useState(5);
  const [minimum, setMinimum] = useState<Severity>("info");

  const range = contextWindow(ts, minutes);
  const valid = Boolean(range && host && Number.isInteger(focusId) && focusId > 0);

  const events = useQuery({
    queryKey: ["events", "context", host, range?.since, range?.until],
    queryFn: () =>
      api.get<Page<EventRow>>(
        `/events${query({ host_id: host, since: range?.since, until: range?.until, limit: EVENT_LIMIT })}`,
      ),
    enabled: valid,
  });
  const alerts = useQuery({
    queryKey: ["alerts", "context", host],
    queryFn: () => api.get<Page<Alert>>(`/alerts${query({ host_id: host, limit: 100 })}`),
    enabled: valid,
  });

  if (!range || !valid) {
    return (
      <>
        <PageHeader title="Olay Bağlamı" subtitle="Bir olayın çevresinde bilgisayarda neler olduğu" />
        <section className="card">
          <Empty title="Bağlam için bir olay seçin">
            <Link to="/events">Olay kayıtlarına git</Link>
          </Empty>
        </section>
      </>
    );
  }

  const focusTime = new Date(ts).getTime();
  const rows = (events.data?.items ?? []).filter((item) => item.id === focusId || atLeast(item.severity, minimum)).reverse();
  const now = Date.now();
  const activeAlerts = (alerts.data?.items ?? []).filter((item) =>
    overlapsWindow(item.first_seen, item.resolved_at, range.since, range.until, now),
  );
  const hostName = events.data?.items[0]?.hostname;
  const eventTotal = events.data?.total ?? 0;
  const focusMissing = Boolean(events.data) && !events.data?.items.some((item) => item.id === focusId);

  return (
    <>
      <PageHeader
        title="Olay Bağlamı"
        subtitle={`${formatDateTime(ts)} ± ${minutes} dk${hostName ? ` · ${hostName}` : ""}`}
        actions={
          <Link className="btn" to={`/hosts/${host}`}>
            Bilgisayara git
          </Link>
        }
      />
      <section className="card">
        <div className="toolbar">
          <Segmented value={minutes} options={MINUTES} onChange={setMinutes} />
          <select
            className="select"
            value={minimum}
            onChange={(event) => setMinimum(event.target.value as Severity)}
            aria-label="En düşük önem"
          >
            {MINIMUMS.map((item) => (
              <option key={item} value={item}>
                {item === "info" ? "Tüm önem dereceleri" : `${SEVERITY_LABEL[item]} ve üstü`}
              </option>
            ))}
          </select>
        </div>

        <ErrorNotice error={events.error} />
        {focusMissing && (
          <p className="muted" style={{ padding: "0 16px" }}>
            Seçilen olay bu listede yok.{" "}
            {eventTotal > EVENT_LIMIT ? "Görmek için aralığı daraltın." : "Kayıt saklama süresi dolduğu için silinmiş olabilir."}
          </p>
        )}
        {events.isLoading ? (
          <Loading />
        ) : !events.data ? null : rows.length === 0 ? (
          <Empty title="Bu aralıkta kayıt yok">Seçilen önem derecesinde kayıt bulunmuyor.</Empty>
        ) : (
          <>
            {eventTotal > EVENT_LIMIT && (
              <p className="muted" style={{ padding: "0 16px" }}>
                Bu aralıkta {formatNumber(eventTotal)} kayıt var; en yeni {formatNumber(EVENT_LIMIT)} tanesi gösteriliyor.
              </p>
            )}
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Fark</th>
                    <th>Zaman</th>
                    <th>Önem</th>
                    <th>Kategori</th>
                    <th>Mesaj</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((item) => (
                    <tr key={item.id} className={item.id === focusId ? "ctx-focus" : undefined}>
                      <td className="num" style={{ whiteSpace: "nowrap" }}>
                        {formatOffset(new Date(item.ts).getTime() - focusTime)}
                      </td>
                      <td className="num" style={{ whiteSpace: "nowrap" }}>
                        {formatDateTime(item.ts)}
                      </td>
                      <td>
                        <SeverityBadge severity={item.severity} />
                      </td>
                      <td>{categoryLabel(item.category)}</td>
                      <td style={{ maxWidth: 560 }}>
                        <div className="truncate">{item.message}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      <section className="card" style={{ marginTop: 14 }}>
        <div className="card-header">
          <h2 className="card-title">Bu aralıkta etkin uyarılar</h2>
        </div>
        <ErrorNotice error={alerts.error} />
        {alerts.isLoading ? (
          <Loading />
        ) : !alerts.data ? null : activeAlerts.length === 0 ? (
          <Empty title="Bu aralıkta etkin uyarı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Uyarı</th>
                  <th>Önem</th>
                  <th>Durum</th>
                  <th>İlk görülme</th>
                  <th>Kapanma</th>
                </tr>
              </thead>
              <tbody>
                {activeAlerts.map((item) => (
                  <tr key={item.id}>
                    <td>{item.title}</td>
                    <td>
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td>
                      <StatusBadge status={item.status} />
                    </td>
                    <td className="num">{formatDateTime(item.first_seen)}</td>
                    <td className="num">{item.resolved_at ? formatDateTime(item.resolved_at) : "Açık"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {alerts.data && alerts.data.total > alerts.data.items.length && (
          <p className="muted" style={{ marginTop: 10 }}>
            Bilgisayarda {formatNumber(alerts.data.total)} uyarı var; en son görülen {formatNumber(alerts.data.items.length)} tanesine
            bakıldı.
          </p>
        )}
      </section>
    </>
  );
}
