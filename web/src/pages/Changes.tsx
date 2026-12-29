import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented, Stat } from "../components/ui";
import { api, type FleetDrift, type FleetSessions, type UserSession } from "../lib/api";
import { formatDateTime, formatNumber, formatRelative } from "../lib/format";
import { matchesAccount } from "../lib/respond";
import { getFleetAccounts } from "../lib/respondApi";
import "./Ops.css";

type View = "drift" | "sessions" | "accounts";
const VIEWS: { value: View; label: string }[] = [
  { value: "drift", label: "Temel durum sapması" },
  { value: "sessions", label: "Etkin oturumlar" },
  { value: "accounts", label: "Yerel hesaplar" },
];

function DriftView() {
  const query = useQuery({
    queryKey: ["fleet", "drift"],
    queryFn: () => api.get<FleetDrift>("/fleet/drift"),
    refetchInterval: 60_000,
  });
  const data = query.data;
  if (query.error) return <ErrorNotice error={query.error} />;
  if (!data) return <Loading />;
  const differences = data.hosts.reduce((sum, host) => sum + (host.total ?? 0), 0);

  return (
    <div className="stack">
      <div className="grid cols-3 ops-stats">
        <Stat label="Temel durumu kayıtlı" value={`${data.with_baseline} / ${data.hosts.length}`} foot="Bilgisayar" />
        <Stat label="Sapma gösteren" value={data.drifted} foot="Bilgisayar" />
        <Stat label="Toplam fark" value={formatNumber(differences)} foot="Port, başlangıç öğesi ve program" />
      </div>
      <Card
        title="Bilgisayarların temel duruma göre farkı"
        note="Temel durum, yöneticinin bir bilgisayar için olağan kabul ettiği dinleme portları, başlangıç öğeleri ve programlardır; bilgisayarın Sapma sekmesinden kaydedilir. Fark, ajanın son bildirdiği durumla karşılaştırılarak bulunur."
        flush
      >
        {data.hosts.length === 0 ? (
          <Empty title="Kayıtlı bilgisayar yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Bilgisayar</th>
                  <th>Temel durum</th>
                  <th className="right">Yeni port</th>
                  <th className="right">Kapanan port</th>
                  <th className="right">Yeni başlangıç öğesi</th>
                  <th className="right">Kaldırılan öğe</th>
                  <th className="right">Yeni program</th>
                  <th className="right">Toplam</th>
                </tr>
              </thead>
              <tbody>
                {data.hosts.map((host) => (
                  <tr key={host.host_id}>
                    <td>
                      <Link to={`/hosts/${host.host_id}?tab=drift`} className="cell-title">
                        {host.name}
                      </Link>
                    </td>
                    {host.counts ? (
                      <>
                        <td>
                          <div className="num">{formatDateTime(host.baseline_ts)}</div>
                          <div className="cell-sub">{host.created_by}</div>
                        </td>
                        <td className="right num">{host.counts.listening_added}</td>
                        <td className="right num">{host.counts.listening_removed}</td>
                        <td className="right num">{host.counts.startup_added}</td>
                        <td className="right num">{host.counts.startup_removed}</td>
                        <td className="right num">{host.counts.programs_added}</td>
                        <td className="right num">
                          <span className={host.total ? "ops-urgent" : undefined}>{host.total}</span>
                        </td>
                      </>
                    ) : (
                      <td colSpan={7} className="muted">
                        Temel durum kaydedilmemiş
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

export function SessionList({ sessions }: { sessions: UserSession[] }) {
  return (
    <ul className="session-list">
      {sessions.map((session, index) => (
        <li key={index}>
          <b>{session.user}</b>
          {session.terminal && <span className="mono muted">{session.terminal}</span>}
          {session.remote ? <span className="badge ops-remote">Uzak · {session.origin}</span> : <span className="badge">Yerel</span>}
          {session.started !== null && (
            <span className="muted" title={formatDateTime(session.started * 1000)}>
              {formatRelative(new Date(session.started * 1000).toISOString())}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function SessionsView() {
  const query = useQuery({
    queryKey: ["fleet", "sessions"],
    queryFn: () => api.get<FleetSessions>("/fleet/sessions"),
    refetchInterval: 30_000,
  });
  const data = query.data;
  if (query.error) return <ErrorNotice error={query.error} />;
  if (!data) return <Loading />;
  if (data.reporting === 0) {
    return (
      <Empty title="Oturum bildiren ajan yok">
        Oturum bilgisi ajanın güncel sürümüyle toplanır. Ajanı güncellediğinizde burada görünür.
      </Empty>
    );
  }
  const signedIn = data.hosts.filter((host) => host.sessions.length > 0);

  return (
    <div className="stack">
      <div className="grid cols-4 ops-stats">
        <Stat label="Etkin oturum" value={formatNumber(data.sessions)} />
        <Stat label="Uzaktan oturum" value={formatNumber(data.remote)} foot="Ağ üzerinden açılanlar" />
        <Stat label="Kullanıcı" value={formatNumber(data.users.length)} />
        <Stat label="Oturum bildiren" value={formatNumber(data.reporting)} foot="Bilgisayar" />
      </div>
      <div className="grid cols-2 ops-two">
        <Card title="Kullanıcıya göre" note="Bir kullanıcının aynı anda oturum açık tuttuğu bilgisayarlar." flush>
          {data.users.length === 0 ? (
            <Empty title="Açık oturum yok" />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Kullanıcı</th>
                    <th>Bilgisayarlar</th>
                    <th className="right">Oturum</th>
                    <th className="right">Uzak</th>
                  </tr>
                </thead>
                <tbody>
                  {data.users.map((user) => (
                    <tr key={user.user}>
                      <td className="cell-title">{user.user}</td>
                      <td>
                        {user.hosts.map((host, index) => (
                          <span key={host.host_id}>
                            {index > 0 && ", "}
                            <Link to={`/hosts/${host.host_id}?tab=drift`}>{host.name}</Link>
                          </span>
                        ))}
                      </td>
                      <td className="right num">{user.sessions}</td>
                      <td className="right num">{user.remote || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Bilgisayara göre" note="Ajanın son bildirdiği oturumlar.">
          {signedIn.length === 0 ? (
            <Empty title="Açık oturum yok" />
          ) : (
            signedIn.map((host) => (
              <div className="session-host" key={host.host_id}>
                <div className="row-between">
                  <Link to={`/hosts/${host.host_id}?tab=drift`} className="cell-title">
                    {host.name}
                  </Link>
                  <span className="cell-sub">{formatRelative(host.ts)}</span>
                </div>
                <SessionList sessions={host.sessions} />
              </div>
            ))
          )}
        </Card>
      </div>
    </div>
  );
}

const ACCOUNT_ROWS = 200;
const HOSTS_SHOWN = 6;

function AccountsView() {
  const [term, setTerm] = useState("");
  const [adminsOnly, setAdminsOnly] = useState(false);
  const query = useQuery({ queryKey: ["fleet", "accounts"], queryFn: getFleetAccounts, refetchInterval: 60_000 });
  const data = query.data;
  if (query.error) return <ErrorNotice error={query.error} />;
  if (!data) return <Loading />;
  if (data.reporting === 0) {
    return (
      <Empty title="Yerel hesap bildiren ajan yok">
        Hesaplar ajanın güncel sürümüyle toplanır. Ajanı güncellediğinizde burada görünür.
      </Empty>
    );
  }
  const visible = data.accounts.filter((account) => (!adminsOnly || account.admin_on > 0) && matchesAccount(account, term));

  return (
    <div className="stack">
      <div className="grid cols-3 ops-stats">
        <Stat label="Hesap bildiren" value={`${data.reporting} / ${data.hosts_total}`} foot="Bilgisayar" />
        <Stat label="Farklı hesap" value={`${formatNumber(data.accounts.length)}${data.truncated ? "+" : ""}`} />
        <Stat label="Yönetici yetkili hesap" value={formatNumber(data.admins)} foot="En az bir bilgisayarda" />
      </div>
      <Card
        title="Yerel hesaplar"
        note="Aynı adı taşıyan hesaplar bir satırda toplanır; en çok bilgisayarda yönetici olan hesap en üsttedir."
        flush
      >
        <div className="toolbar">
          <input
            className="input"
            value={term}
            onChange={(event) => setTerm(event.target.value)}
            placeholder="Hesap veya bilgisayar ara"
            aria-label="Hesap veya bilgisayar ara"
          />
          <label className="row">
            <input type="checkbox" checked={adminsOnly} onChange={(event) => setAdminsOnly(event.target.checked)} />
            Yalnızca yöneticiler
          </label>
        </div>
        {data.truncated && <div className="notice">Yalnızca ilk {formatNumber(data.accounts.length)} hesap listeleniyor.</div>}
        {visible.length === 0 ? (
          <Empty title="Eşleşen hesap yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Hesap</th>
                  <th className="right">Yönetici olduğu</th>
                  <th className="right">Bulunduğu</th>
                  <th>Bilgisayarlar</th>
                </tr>
              </thead>
              <tbody>
                {visible.slice(0, ACCOUNT_ROWS).map((account) => (
                  <tr key={account.name}>
                    <td className="cell-title">{account.name}</td>
                    <td className="right num">{account.admin_on}</td>
                    <td className="right num">{account.hosts.length}</td>
                    <td>
                      {account.hosts.slice(0, HOSTS_SHOWN).map((host, index) => (
                        <span key={host.host_id}>
                          {index > 0 && ", "}
                          <Link to={`/hosts/${host.host_id}?tab=security`}>{host.name}</Link>
                          {host.admin && <span className="muted"> (yönetici)</span>}
                        </span>
                      ))}
                      {account.hosts.length > HOSTS_SHOWN && (
                        <span className="muted" title={account.hosts.slice(HOSTS_SHOWN).map((host) => host.name).join(", ")}>
                          {" "}
                          ve {account.hosts.length - HOSTS_SHOWN} bilgisayar daha
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {visible.length > ACCOUNT_ROWS && (
          <div className="pagination">İlk {ACCOUNT_ROWS} hesap gösteriliyor; diğerleri için aramayı kullanın.</div>
        )}
      </Card>
    </div>
  );
}

export function ChangesPage() {
  const [view, setView] = useState<View>("drift");
  return (
    <>
      <PageHeader
        title="Değişiklik İzleme"
        subtitle="Bilgisayarların kabul edilen durumdan farkı, o anda kimin oturum açtığı ve hangi hesapların bulunduğu, ajanların son bildirimlerinden."
        actions={<Segmented value={view} options={VIEWS} onChange={setView} />}
      />
      {view === "drift" && <DriftView />}
      {view === "sessions" && <SessionsView />}
      {view === "accounts" && <AccountsView />}
    </>
  );
}
