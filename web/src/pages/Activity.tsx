import { useQuery } from "@tanstack/react-query";
import { useState, type CSSProperties } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Stat } from "../components/ui";
import { api, type HostSummary } from "../lib/api";
import {
  CATEGORY_LABEL, formatDateTime, formatDuration, formatNumber, formatPercent, SEVERITY_LABEL,
} from "../lib/format";
import { heatShade, hourRange, WEEKDAYS } from "../lib/workbench";
import { workbenchApi, type Heatmap } from "../lib/workbenchApi";
import "./Workbench.css";

type Tab = "heatmap" | "outages";
const TABS: { value: Tab; label: string }[] = [
  { value: "heatmap", label: "Olay ısı haritası" },
  { value: "outages", label: "Kesinti günlüğü" },
];
const HOURS = Array.from({ length: 24 }, (_, hour) => hour);

function Grid({ data }: { data: Heatmap }) {
  return (
    <div className="wb-heat-scroll">
      <div className="wb-heat" role="img" aria-label="Haftanın günü ve saate göre olay sayısı">
        <span />
        {HOURS.map((hour) => (
          <span className="wb-heat-hour" key={hour}>
            {hour % 3 === 0 ? hour : ""}
          </span>
        ))}
        {data.cells.map((day, index) => [
          <span className="wb-heat-label" key={WEEKDAYS[index]}>
            {WEEKDAYS[index]}
          </span>,
          ...day.map((count, hour) => (
            <span
              key={`${index}-${hour}`}
              className="wb-heat-cell"
              style={{ "--shade": `${heatShade(count, data.max)}%` } as CSSProperties}
              title={`${WEEKDAYS[index]} ${hourRange(hour)}: ${formatNumber(count)} olay`}
            />
          )),
        ])}
      </div>
    </div>
  );
}

function HeatmapTab() {
  const [days, setDays] = useState(7);
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [host, setHost] = useState("");
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api.get<HostSummary[]>("/hosts") });
  const map = useQuery({
    queryKey: ["workbench", "heatmap", days, category, severity, host],
    queryFn: () => workbenchApi.heatmap({ days, category, severity, host_id: host }),
    refetchInterval: 60_000,
  });
  const data = map.data;

  return (
    <div className="stack">
      <section className="card">
        <div className="toolbar" style={{ borderBottom: 0 }}>
          <select className="select" value={days} onChange={(event) => setDays(Number(event.target.value))} aria-label="Zaman aralığı">
            {[1, 7, 14, 30].map((value) => (
              <option key={value} value={value}>
                Son {value} gün
              </option>
            ))}
          </select>
          <select className="select" value={category} onChange={(event) => setCategory(event.target.value)} aria-label="Kategori">
            <option value="">Tüm kategoriler</option>
            {Object.entries(CATEGORY_LABEL).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select className="select" value={severity} onChange={(event) => setSeverity(event.target.value)} aria-label="Önem">
            <option value="">Tüm önem düzeyleri</option>
            {Object.entries(SEVERITY_LABEL).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select className="select" value={host} onChange={(event) => setHost(event.target.value)} aria-label="Bilgisayar">
            <option value="">Tüm bilgisayarlar</option>
            {hosts.data?.map((item) => (
              <option key={item.id} value={item.id}>
                {item.display_name}
              </option>
            ))}
          </select>
        </div>
      </section>
      <ErrorNotice error={map.error ?? hosts.error} />
      {!data ? (
        map.isLoading && <Loading />
      ) : (
        <>
          <div className="grid cols-3">
            <Stat label="Olay" value={formatNumber(data.total)} />
            <Stat label="En yoğun saat dilimi" value={formatNumber(data.max)} foot="Olay" />
            <Stat
              label="Mesai dışı payı"
              value={data.off_hours_share === null ? "-" : formatPercent(data.off_hours_share * 100, 1)}
              foot="Hafta içi 08:00-18:00 dışındakiler"
            />
          </div>
          <Card
            title="Gün ve saate göre olaylar"
            note={`Saatler bu tarayıcının saat dilimine göredir. En fazla ${data.retention_days} günlük olay saklanır.`}
          >
            {data.total === 0 ? <Empty title="Bu seçimde olay yok" /> : <Grid data={data} />}
          </Card>
        </>
      )}
    </div>
  );
}

function OutagesTab() {
  const [days, setDays] = useState(30);
  const log = useQuery({
    queryKey: ["workbench", "outages", days],
    queryFn: () => workbenchApi.outages(days),
    refetchInterval: 30_000,
  });
  const data = log.data;

  return (
    <div className="stack">
      <section className="card">
        <div className="toolbar" style={{ borderBottom: 0 }}>
          <select className="select" value={days} onChange={(event) => setDays(Number(event.target.value))} aria-label="Zaman aralığı">
            {[7, 30, 90, 365].map((value) => (
              <option key={value} value={value}>
                Son {value} gün
              </option>
            ))}
          </select>
          <span className="muted">
            Kesintiler "Ajan ile bağlantı kesildi" uyarılarından okunur; kural susturulmuşken veya bakım sırasında
            yaşanan kesintiler burada yer almaz.
          </span>
        </div>
      </section>
      <ErrorNotice error={log.error} />
      {!data ? (
        log.isLoading && <Loading />
      ) : data.total === 0 ? (
        <Empty title="Kesinti kaydı yok">Bu aralıkta bağlantısı kesilen bilgisayar olmadı.</Empty>
      ) : (
        <>
          <div className="grid cols-3">
            <Stat label="Kesinti" value={formatNumber(data.total)} foot={data.truncated ? "En yeni kayıtlar" : undefined} />
            <Stat label="Süren kesinti" value={formatNumber(data.ongoing)} />
            <Stat label="Etkilenen bilgisayar" value={formatNumber(data.hosts.length)} />
          </div>
          <Card title="Bilgisayara göre" flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Bilgisayar</th>
                    <th className="right">Kesinti</th>
                    <th className="right">Toplam süre</th>
                    <th className="right">En uzun</th>
                    <th>Son başlangıç</th>
                  </tr>
                </thead>
                <tbody>
                  {data.hosts.map((host) => (
                    <tr key={host.host_id}>
                      <td>
                        <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                      </td>
                      <td className="right num">{host.count}</td>
                      <td className="right num">{formatDuration(host.total_seconds)}</td>
                      <td className="right num">{formatDuration(host.longest_seconds)}</td>
                      <td className="num">{formatDateTime(host.last_start)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Card title="Kesintiler" flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Bilgisayar</th>
                    <th>Başlangıç</th>
                    <th>Bitiş</th>
                    <th className="right">Süre</th>
                  </tr>
                </thead>
                <tbody>
                  {data.outages.map((outage) => (
                    <tr key={outage.alert_id}>
                      <td>
                        <Link to={`/hosts/${outage.host_id}`}>{outage.name}</Link>
                      </td>
                      <td className="num" title={`Algılandı: ${formatDateTime(outage.detected)}`}>
                        {formatDateTime(outage.start)}
                      </td>
                      <td className="num">
                        {outage.ongoing ? (
                          <span className="badge">
                            <span className="dot critical" />
                            Sürüyor
                          </span>
                        ) : (
                          formatDateTime(outage.end)
                        )}
                      </td>
                      <td className="right num">{formatDuration(outage.seconds)}</td>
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

export function ActivityPage() {
  const [tab, setTab] = useState<Tab>("heatmap");
  return (
    <>
      <PageHeader title="Etkinlik" subtitle="Olayların haftaya dağılımı ve bilgisayarların bağlantı kesintileri." />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "heatmap" ? <HeatmapTab /> : <OutagesTab />}
    </>
  );
}
