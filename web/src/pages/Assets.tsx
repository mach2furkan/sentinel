import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Stat } from "../components/ui";
import { formatBytes, formatDateTime, formatNumber } from "../lib/format";
import { shortHash } from "../lib/workbench";
import { workbenchApi, type FileAction, type HostRef } from "../lib/workbenchApi";
import "./Workbench.css";

type Tab = "usb" | "integrity";
const TABS: { value: Tab; label: string }[] = [
  { value: "usb", label: "USB aygıtları" },
  { value: "integrity", label: "Dosya bütünlüğü" },
];
const ACTION_LABEL: Record<FileAction, string> = { modified: "Değiştirildi", created: "Oluşturuldu", deleted: "Silindi" };

const HostList = ({ hosts }: { hosts: HostRef[] }) => (
  <>
    {hosts.map((host, index) => (
      <span key={host.host_id}>
        {index > 0 && ", "}
        <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
      </span>
    ))}
  </>
);

function Coverage({ days, retention, truncated, events }: { days: number; retention: number; truncated: boolean; events: number }) {
  return (
    <div className="muted">
      {days > retention && `En fazla ${retention} günlük olay saklanır. `}
      {truncated
        ? `Yalnızca en yeni ${formatNumber(events)} olay değerlendirildi.`
        : `${formatNumber(events)} olay değerlendirildi.`}
    </div>
  );
}

function UsbTab({ days }: { days: number }) {
  const query = useQuery({
    queryKey: ["workbench", "usb", days],
    queryFn: () => workbenchApi.usb(days),
    refetchInterval: 60_000,
  });
  const data = query.data;
  if (!data) return query.error ? <ErrorNotice error={query.error} /> : <Loading />;

  return (
    <div className="stack">
      <ErrorNotice error={query.error} />
      <Coverage days={days} retention={data.retention_days} truncated={data.truncated} events={data.events} />
      <div className="grid cols-3">
        <Stat label="Aygıt" value={formatNumber(data.devices.length)} />
        <Stat label="Paylaşılan aygıt" value={formatNumber(data.devices.filter((d) => d.shared).length)} foot="Birden çok bilgisayarda görülen" />
        <Stat label="Bilgisayar" value={formatNumber(data.hosts.length)} />
      </div>
      <Card title="Aygıtlar" note="Seri numarası bildirmeyen aygıtlar ad ve boyuta göre gruplanır; aynı model iki aygıt tek satırda görünebilir." flush>
        {data.devices.length === 0 ? (
          <Empty title="Harici aygıt kaydı yok">Bu aralıkta hiçbir ajan harici depolama olayı bildirmedi.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Aygıt</th>
                  <th>Seri no</th>
                  <th className="right">Boyut</th>
                  <th className="right">Bağlanma</th>
                  <th>Bilgisayarlar</th>
                  <th>İlk görülme</th>
                  <th>Son görülme</th>
                </tr>
              </thead>
              <tbody>
                {data.devices.map((device) => (
                  <tr key={device.key}>
                    <td className="wb-wrap">
                      <div className="cell-title">{device.device}</div>
                      {device.shared && (
                        <span className="badge">
                          <span className="dot medium" />
                          Birden çok bilgisayarda
                        </span>
                      )}
                    </td>
                    <td className="mono">{device.serial ?? "Bildirilmedi"}</td>
                    <td className="right num">{formatBytes(device.size)}</td>
                    <td className="right num">{device.connections}</td>
                    <td className="wb-wrap">
                      <HostList hosts={device.hosts} />
                    </td>
                    <td className="num">{formatDateTime(device.first_seen)}</td>
                    <td className="num">{formatDateTime(device.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {data.hosts.length > 0 && (
        <Card title="Bilgisayara göre" flush>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Bilgisayar</th>
                  <th className="right">Farklı aygıt</th>
                  <th className="right">Bağlanma</th>
                </tr>
              </thead>
              <tbody>
                {data.hosts.map((host) => (
                  <tr key={host.host_id}>
                    <td>
                      <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                    </td>
                    <td className="right num">{host.devices}</td>
                    <td className="right num">{host.connections}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}

function IntegrityTab({ days }: { days: number }) {
  const query = useQuery({
    queryKey: ["workbench", "integrity", days],
    queryFn: () => workbenchApi.integrity(days),
    refetchInterval: 60_000,
  });
  const data = query.data;
  if (!data) return query.error ? <ErrorNotice error={query.error} /> : <Loading />;

  return (
    <div className="stack">
      <ErrorNotice error={query.error} />
      <Coverage days={days} retention={data.retention_days} truncated={data.truncated} events={data.events} />
      {data.paths.length === 0 ? (
        <Empty title="Dosya değişikliği kaydı yok">Bu aralıkta izlenen dosyalarda değişiklik bildirilmedi.</Empty>
      ) : (
        <>
          <Card title="Dosyaya göre" note="Birden çok bilgisayarda değişen dosyalar önce listelenir." flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Dosya</th>
                    <th className="right">Değişiklik</th>
                    <th>Son işlem</th>
                    <th>Son özet</th>
                    <th>Bilgisayarlar</th>
                  </tr>
                </thead>
                <tbody>
                  {data.paths.map((item) => (
                    <tr key={item.path}>
                      <td className="mono wb-wrap">{item.path}</td>
                      <td className="right num" title={`Değiştirme ${item.actions.modified}, oluşturma ${item.actions.created}, silme ${item.actions.deleted}`}>
                        {item.changes}
                      </td>
                      <td>
                        {ACTION_LABEL[item.last_action]}
                        <div className="cell-sub num">{formatDateTime(item.last_change)}</div>
                      </td>
                      <td className="mono" title={item.last_sha256 ?? undefined}>{shortHash(item.last_sha256)}</td>
                      <td className="wb-wrap">
                        <HostList hosts={item.hosts} />
                        {item.shared && (
                          <div className="cell-sub">{item.same_content ? "Hepsinde aynı içerik" : "İçerikler farklı"}</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Card title="Bilgisayara göre" flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Bilgisayar</th>
                    <th className="right">Değişiklik</th>
                    <th className="right">Dosya</th>
                  </tr>
                </thead>
                <tbody>
                  {data.hosts.map((host) => (
                    <tr key={host.host_id}>
                      <td>
                        <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                      </td>
                      <td className="right num">{host.changes}</td>
                      <td className="right num">{host.paths}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}

export function AssetsPage() {
  const [tab, setTab] = useState<Tab>("usb");
  const [days, setDays] = useState(7);
  return (
    <>
      <PageHeader
        title="Aygıt ve Dosya İzleme"
        subtitle="Bilgisayarlara takılan harici aygıtlar ve izlenen dosyalardaki değişiklikler."
        actions={
          <select className="select" value={days} onChange={(event) => setDays(Number(event.target.value))} aria-label="Zaman aralığı">
            {[1, 7, 30, 90].map((value) => (
              <option key={value} value={value}>
                Son {value} gün
              </option>
            ))}
          </select>
        }
      />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "usb" ? <UsbTab days={days} /> : <IntegrityTab days={days} />}
    </>
  );
}
