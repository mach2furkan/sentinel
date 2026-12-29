import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, Stat } from "../components/ui";
import type { EventRow } from "../lib/api";
import { categoryLabel, formatDateTime, formatNumber, formatRelative } from "../lib/format";
import { traceTarget, type TraceMode } from "../lib/workbench";
import { workbenchApi, type HostRef, type TraceSession } from "../lib/workbenchApi";
import "./Workbench.css";

const MODES: { value: TraceMode; label: string }[] = [
  { value: "user", label: "Kullanıcı" },
  { value: "address", label: "IP adresi" },
];
const HOURS = [
  { value: 1, label: "Son 1 saat" },
  { value: 24, label: "Son 24 saat" },
  { value: 168, label: "Son 7 gün" },
  { value: 336, label: "Son 14 gün" },
];

const HostLink = ({ host }: { host: HostRef }) => <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>;

function Sessions({ sessions }: { sessions: TraceSession[] }) {
  return (
    <Card title="Şu anki oturumlar" note="Ajanların son bildirdiği oturumlar" flush>
      {sessions.length === 0 ? (
        <Empty title="Açık oturum yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Bilgisayar</th>
                <th>Kullanıcı</th>
                <th>Kaynak</th>
                <th>Uçbirim</th>
                <th>Bildirim</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((session, index) => (
                <tr key={index}>
                  <td>
                    <HostLink host={session} />
                  </td>
                  <td>{session.user}</td>
                  <td className="mono">{session.remote ? session.origin : "Yerel"}</td>
                  <td className="mono">{session.terminal || "-"}</td>
                  <td className="num">{formatRelative(session.ts)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Failures({ rows, title, label }: { title: string; label: string; rows: { key: string; node: React.ReactNode; failures: number }[] }) {
  return (
    <Card title={title} flush>
      {rows.length === 0 ? (
        <Empty title="Başarısız deneme yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>{label}</th>
                <th className="right">Deneme</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.key}>
                  <td>{row.node}</td>
                  <td className="right num">{formatNumber(row.failures)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Events({ events, truncated, retention }: { events: EventRow[]; truncated: boolean; retention: number }) {
  return (
    <Card
      title="Olay kayıtları"
      note={`${truncated ? `En yeni ${events.length} kayıt. ` : ""}En fazla ${retention} günlük olay saklanır.`}
      flush
    >
      {events.length === 0 ? (
        <Empty title="Bu aralıkta olay yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Bilgisayar</th>
                <th>Önem</th>
                <th>Kategori</th>
                <th>Mesaj</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td className="num">{formatDateTime(event.ts)}</td>
                  <td>
                    <Link to={`/hosts/${event.host_id}`}>{event.hostname ?? event.host_id}</Link>
                  </td>
                  <td>
                    <SeverityBadge severity={event.severity} />
                  </td>
                  <td>{categoryLabel(event.category)}</td>
                  <td className="wb-wrap">{event.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function UserResult({ name, hours }: { name: string; hours: number }) {
  const trace = useQuery({
    queryKey: ["workbench", "trace", "user", name, hours],
    queryFn: () => workbenchApi.traceUser(name, hours),
    refetchInterval: 30_000,
  });
  const data = trace.data;
  if (!data) return trace.error ? <ErrorNotice error={trace.error} /> : <Loading />;

  return (
    <div className="stack">
      <ErrorNotice error={trace.error} />
      <div className="grid cols-4">
        <Stat label="Bilgisayar" value={formatNumber(data.hosts.length)} />
        <Stat label="Açık oturum" value={formatNumber(data.sessions_now.length)} />
        <Stat label="Başarısız deneme" value={formatNumber(data.auth.failures)} />
        <Stat label="Son başarısız deneme" value={data.auth.last ? formatRelative(data.auth.last) : "Yok"} />
      </div>
      <Card title="İzin görüldüğü bilgisayarlar">
        {data.hosts.length === 0 ? (
          <Empty title="Bu kullanıcıya ait kayıt yok" />
        ) : (
          <div className="wb-chips">
            {data.hosts.map((host) => (
              <Link key={host.host_id} className="btn small" to={`/hosts/${host.host_id}`}>
                {host.name}
              </Link>
            ))}
          </div>
        )}
      </Card>
      <Sessions sessions={data.sessions_now} />
      <Card title="Çalışan süreçler" note="Ajanlar kaynak tüketimine göre öndeki süreçleri bildirir" flush>
        {data.processes_now.length === 0 ? (
          <Empty title="Bildirilen süreçlerde bu kullanıcı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Bilgisayar</th>
                  <th className="right">Süreç</th>
                  <th>Programlar</th>
                </tr>
              </thead>
              <tbody>
                {data.processes_now.map((row) => (
                  <tr key={row.host_id}>
                    <td>
                      <HostLink host={row} />
                    </td>
                    <td className="right num">{row.count}</td>
                    <td className="wb-wrap mono">{row.programs.join(", ") || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="grid cols-2">
        <Failures
          title="Başarısız denemeler: bilgisayara göre"
          label="Bilgisayar"
          rows={data.auth.by_host.map((row) => ({ key: row.host_id, node: <HostLink host={row} />, failures: row.failures }))}
        />
        <Failures
          title="Başarısız denemeler: adrese göre"
          label="Kaynak adres"
          rows={data.auth.by_address.map((row) => ({
            key: row.address,
            node: (
              <Link className="mono" to={`/trace?ip=${encodeURIComponent(row.address)}`}>
                {row.address}
              </Link>
            ),
            failures: row.failures,
          }))}
        />
      </div>
      <Events events={data.events} truncated={data.events_truncated} retention={data.retention_days} />
    </div>
  );
}

function AddressResult({ ip, hours }: { ip: string; hours: number }) {
  const trace = useQuery({
    queryKey: ["workbench", "trace", "address", ip, hours],
    queryFn: () => workbenchApi.traceAddress(ip, hours),
    refetchInterval: 30_000,
  });
  const data = trace.data;
  if (!data) return trace.error ? <ErrorNotice error={trace.error} /> : <Loading />;

  return (
    <div className="stack">
      <ErrorNotice error={trace.error} />
      <div className="row" style={{ flexWrap: "wrap" }}>
        <span className="mono">{data.ip}</span>
        <span className="badge">{data.internal ? "İç ağ" : "İnternet"}</span>
        {data.blocked && (
          <span className="badge">
            <span className="dot critical" />
            Engelli adres
          </span>
        )}
        {data.hosts_with_address.map((host) => (
          <Link key={host.host_id} className="badge" to={`/hosts/${host.host_id}`}>
            Bu adres: {host.name}
          </Link>
        ))}
      </div>
      <div className="grid cols-4">
        <Stat label="Etkin bağlantı" value={formatNumber(data.connections_now.length)} />
        <Stat label="Açık oturum" value={formatNumber(data.sessions_now.length)} />
        <Stat label="Başarısız deneme" value={formatNumber(data.auth.failures)} />
        <Stat label="Uyarı" value={formatNumber(data.alerts.length)} />
      </div>
      <Card
        title="Bu adrese şu anki bağlantılar"
        note={data.connections_truncated ? `İlk ${data.connections_now.length} bağlantı gösteriliyor` : undefined}
        flush
      >
        {data.connections_now.length === 0 ? (
          <Empty title="Etkin bağlantı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Bilgisayar</th>
                  <th>Süreç</th>
                  <th>Protokol</th>
                  <th className="right">Yerel port</th>
                  <th className="right">Uzak port</th>
                  <th>Durum</th>
                </tr>
              </thead>
              <tbody>
                {data.connections_now.map((row, index) => (
                  <tr key={index}>
                    <td>
                      <HostLink host={row} />
                    </td>
                    <td className="mono">{row.process || "-"}</td>
                    <td>{row.protocol || "-"}</td>
                    <td className="right mono">{row.local_port || "-"}</td>
                    <td className="right mono">{row.remote_port || "-"}</td>
                    <td>{row.status || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Sessions sessions={data.sessions_now} />
      <div className="grid cols-2">
        <Failures
          title="Başarısız denemeler: bilgisayara göre"
          label="Bilgisayar"
          rows={data.auth.by_host.map((row) => ({ key: row.host_id, node: <HostLink host={row} />, failures: row.failures }))}
        />
        <Failures
          title="Başarısız denemeler: hesaba göre"
          label="Kullanıcı"
          rows={data.auth.users.map((row) => ({
            key: row.user,
            node: <Link to={`/trace?user=${encodeURIComponent(row.user)}`}>{row.user}</Link>,
            failures: row.failures,
          }))}
        />
      </div>
      <Card title="Uyarılar" flush>
        {data.alerts.length === 0 ? (
          <Empty title="Bu adresle ilgili uyarı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Uyarı</th>
                  <th>Bilgisayar</th>
                  <th>Önem</th>
                  <th>Son görülme</th>
                </tr>
              </thead>
              <tbody>
                {data.alerts.map((alert) => (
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
                    <td className="num">{formatDateTime(alert.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Events events={data.events} truncated={data.events_truncated} retention={data.retention_days} />
    </div>
  );
}

function TargetForm({ mode, value, onSearch }: { mode: TraceMode; value: string; onSearch: (value: string) => void }) {
  const [text, setText] = useState(value);
  return (
    <form
      className="row wb-grow"
      onSubmit={(event) => {
        event.preventDefault();
        if (text.trim()) onSearch(text.trim());
      }}
    >
      <div className="search">
        <Search size={15} />
        <input
          className="input"
          maxLength={mode === "user" ? 128 : 64}
          placeholder={mode === "user" ? "Kullanıcı adı" : "IP adresi, örnek: 203.0.113.9"}
          aria-label={mode === "user" ? "Kullanıcı adı" : "IP adresi"}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      </div>
      <button className="btn primary" type="submit" disabled={!text.trim()}>
        İzini sür
      </button>
    </form>
  );
}

export function TracePage() {
  const [params, setParams] = useSearchParams();
  const { mode, value } = traceTarget(`?${params}`);
  const [hours, setHours] = useState(24);
  const open = (next: TraceMode, target: string) => setParams(next === "user" ? { user: target } : { ip: target });

  return (
    <>
      <PageHeader
        title="İz Sürme"
        subtitle="Bir hesabın veya adresin filo genelinde ne yaptığı: güncel bildirimlerden ve saklanan olaylardan."
      />
      <div className="stack">
        <section className="card">
          <div className="toolbar" style={{ borderBottom: 0 }}>
            <Segmented value={mode} options={MODES} onChange={(next) => open(next, "")} />
            <TargetForm key={`${mode}:${value}`} mode={mode} value={value} onSearch={(target) => open(mode, target)} />
            <select className="select" value={hours} onChange={(event) => setHours(Number(event.target.value))} aria-label="Zaman aralığı">
              {HOURS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>
        </section>
        {!value ? (
          <Empty title={mode === "user" ? "İzlenecek kullanıcıyı yazın" : "İzlenecek IP adresini yazın"} />
        ) : mode === "user" ? (
          <UserResult name={value} hours={hours} />
        ) : (
          <AddressResult ip={value} hours={hours} />
        )}
      </div>
    </>
  );
}
