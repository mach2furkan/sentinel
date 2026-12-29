import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Stat } from "../components/ui";
import { api, type Exposure, type HuntResult, type NetworkMap, type ProcessInventory } from "../lib/api";
import { formatNumber, formatRelative } from "../lib/format";

type Tab = "search" | "network" | "ports" | "programs";

const TABS: { value: Tab; label: string }[] = [
  { value: "search", label: "Arama" },
  { value: "network", label: "Dış Bağlantı Haritası" },
  { value: "ports", label: "Açık Port Envanteri" },
  { value: "programs", label: "Süreç Envanteri" },
];

const HIT_LABEL = { process: "Süreç", connection: "Bağlantı", listening: "Dinleme portu", startup: "Başlangıç öğesi" } as const;
const FLAG_LABEL = { blocked: "Engelli adres", port: "İzlenen port" } as const;

function HostLink({ id, name }: { id: string; name: string }) {
  return <Link to={`/hosts/${id}`}>{name}</Link>;
}

function SearchTab() {
  const [text, setText] = useState("");
  const [query, setQuery] = useState("");
  const result = useQuery({
    queryKey: ["fleet", "hunt", query],
    queryFn: () => api.get<HuntResult>(`/fleet/hunt?q=${encodeURIComponent(query)}`),
    enabled: query.length >= 2,
  });
  const data = result.data;

  return (
    <div className="stack">
      <Card
        title="Tüm Bilgisayarlarda Ara"
        note="Süreç adı, dosya yolu, kullanıcı, IP adresi, port veya PID. Ajanların son bildirdiği veride aranır ve veri değiştikçe sonuç kendiliğinden yenilenir."
      >
        <form
          className="toolbar"
          style={{ padding: 0 }}
          onSubmit={(event) => {
            event.preventDefault();
            setQuery(text.trim());
          }}
        >
          <div className="search" style={{ flex: 1, maxWidth: 560 }}>
            <Search size={15} />
            <input
              className="input"
              placeholder="örnek: powershell, 203.0.113.9, 3389, \\Temp\\"
              value={text}
              onChange={(event) => setText(event.target.value)}
              aria-label="Filoda ara"
              autoFocus
            />
          </div>
          <button className="btn primary" type="submit" disabled={text.trim().length < 2}>
            Ara
          </button>
        </form>
      </Card>
      <ErrorNotice error={result.error} />
      {query.length < 2 ? null : result.isLoading || !data ? (
        <Loading />
      ) : (
        <Card
          title={`"${data.query}" için ${formatNumber(data.total)} eşleşme, ${data.hosts} bilgisayarda`}
          note={(Object.keys(HIT_LABEL) as (keyof typeof HIT_LABEL)[])
            .filter((kind) => data.counts[kind] > 0)
            .map((kind) => `${HIT_LABEL[kind]}: ${data.counts[kind]}`)
            .join(" · ")}
          flush
        >
          {data.items.length === 0 ? (
            <Empty title="Eşleşme yok">Hiçbir bilgisayarın güncel verisinde bu ifade geçmiyor.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Tür</th>
                    <th>Bilgisayar</th>
                    <th>Bulgu</th>
                    <th>Ayrıntı</th>
                    <th className="right">PID</th>
                    <th>Görülme</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((item, index) => (
                    <tr key={index}>
                      <td>
                        <span className="badge">{HIT_LABEL[item.type]}</span>
                      </td>
                      <td>
                        <HostLink id={item.host_id} name={item.hostname} />
                      </td>
                      <td className="mono">{item.title}</td>
                      <td className="mono truncate" style={{ maxWidth: 420 }} title={item.detail}>
                        {item.detail || "-"}
                      </td>
                      <td className="right mono">{item.pid ?? "-"}</td>
                      <td className="num">{formatRelative(item.seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.truncated && <div className="card-note" style={{ padding: 12 }}>İlk {data.items.length} eşleşme gösteriliyor; aramayı daraltın.</div>}
        </Card>
      )}
    </div>
  );
}

const ROW = 26;

/** Hosts on the left, remote addresses on the right, one line per host that talks to an address. */
function NetworkGraph({ graph }: { graph: NetworkMap["graph"] }) {
  const [focus, setFocus] = useState<string | null>(null);
  const height = Math.max(graph.hosts.length, graph.endpoints.length, 1) * ROW + 16;
  const y = (index: number, count: number) => 8 + ((index + 0.5) * (height - 16)) / Math.max(count, 1);
  const hostY = new Map(graph.hosts.map((host, index) => [host.id, y(index, graph.hosts.length)]));
  const endpointY = new Map(graph.endpoints.map((endpoint, index) => [endpoint.address, y(index, graph.endpoints.length)]));
  const lit = (hostId: string, address: string) => focus === null || focus === hostId || focus === address;
  const linked = useMemo(() => {
    const set = new Set<string>();
    for (const edge of graph.edges) {
      if (focus === edge.host_id) set.add(edge.address);
      if (focus === edge.address) set.add(edge.host_id);
    }
    return set;
  }, [graph.edges, focus]);
  const dim = (id: string) => focus !== null && focus !== id && !linked.has(id);

  return (
    <svg className="netgraph" viewBox={`0 0 1000 ${height}`} role="img" aria-label="Bilgisayarlar ve bağlı oldukları uzak adresler">
      {graph.edges.map((edge) => (
        <path
          key={`${edge.host_id}|${edge.address}`}
          d={`M 250 ${hostY.get(edge.host_id)} C 480 ${hostY.get(edge.host_id)}, 520 ${endpointY.get(edge.address)}, 750 ${endpointY.get(edge.address)}`}
          className={`netgraph-edge ${lit(edge.host_id, edge.address) ? "" : "dim"}`}
          strokeWidth={Math.min(1 + Math.log2(edge.connections), 5)}
        />
      ))}
      {graph.hosts.map((host) => (
        <g
          key={host.id}
          className={`netgraph-node ${dim(host.id) ? "dim" : ""}`}
          onMouseEnter={() => setFocus(host.id)}
          onMouseLeave={() => setFocus(null)}
        >
          <circle cx={250} cy={hostY.get(host.id)} r={6} className="host" />
          <text x={238} y={(hostY.get(host.id) ?? 0) + 4} textAnchor="end">
            {host.name}
          </text>
        </g>
      ))}
      {graph.endpoints.map((endpoint) => (
        <g
          key={endpoint.address}
          className={`netgraph-node ${dim(endpoint.address) ? "dim" : ""}`}
          onMouseEnter={() => setFocus(endpoint.address)}
          onMouseLeave={() => setFocus(null)}
        >
          <circle cx={750} cy={endpointY.get(endpoint.address)} r={6} className={endpoint.flag ? "flagged" : endpoint.scope} />
          <text x={762} y={(endpointY.get(endpoint.address) ?? 0) + 4}>
            {endpoint.address}
          </text>
        </g>
      ))}
    </svg>
  );
}

function NetworkTab() {
  const map = useQuery({ queryKey: ["fleet", "network"], queryFn: () => api.get<NetworkMap>("/fleet/network"), refetchInterval: 15_000 });
  const data = map.data;
  if (map.isLoading || !data) return map.error ? <ErrorNotice error={map.error} /> : <Loading />;
  if (data.endpoints === 0) return <Empty title="Dış bağlantı yok">Hiçbir bilgisayar şu anda başka bir adrese bağlı değil.</Empty>;

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Uzak adres" value={formatNumber(data.endpoints)} foot={`${data.hosts} bilgisayardan`} />
        <Stat label="Etkin bağlantı" value={formatNumber(data.connections)} />
        <Stat label="Ortak adres" value={formatNumber(data.shared)} foot="Birden çok bilgisayarın bağlı olduğu" />
        <Stat label="İşaretli adres" value={formatNumber(data.flagged)} foot="Engelli adres veya izlenen port" />
      </div>
      <Card
        title="Canlı Bağlantı Haritası"
        note={`En çok paylaşılan ${data.graph.endpoints.length} adres. Bir düğümün üzerine gelince bağlantıları öne çıkar.`}
        actions={
          <span className="chart-legend">
            <span>
              <i className="swatch" style={{ background: "var(--series-1)" }} /> İnternet
            </span>
            <span>
              <i className="swatch" style={{ background: "var(--neutral)" }} /> İç ağ
            </span>
            <span>
              <i className="swatch" style={{ background: "var(--critical)" }} /> İşaretli
            </span>
          </span>
        }
      >
        <NetworkGraph graph={data.graph} />
      </Card>
      <Card title="Uzak Adresler" flush>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Adres</th>
                <th>Kapsam</th>
                <th>Bilgisayarlar</th>
                <th>Süreçler</th>
                <th>Portlar</th>
                <th className="right">Bağlantı</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={item.address}>
                  <td className="mono">
                    {item.address}
                    {item.flag && (
                      <span className="badge" style={{ marginLeft: 8 }}>
                        <span className="dot critical" />
                        {FLAG_LABEL[item.flag]}
                      </span>
                    )}
                  </td>
                  <td>{item.scope === "public" ? "İnternet" : "İç ağ"}</td>
                  <td>
                    {item.hosts.slice(0, 4).map((host, index) => (
                      <span key={host.host_id}>
                        {index > 0 && ", "}
                        <HostLink id={host.host_id} name={host.hostname} />
                      </span>
                    ))}
                    {item.host_count > 4 && <span className="muted"> +{item.host_count - 4}</span>}
                  </td>
                  <td className="truncate" style={{ maxWidth: 260 }}>{item.processes.join(", ") || "-"}</td>
                  <td className="mono">{item.ports.join(", ") || "-"}</td>
                  <td className="right num">{item.connections}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function PortsTab() {
  const ports = useQuery({ queryKey: ["fleet", "exposure"], queryFn: () => api.get<Exposure>("/fleet/exposure"), refetchInterval: 15_000 });
  const data = ports.data;
  if (ports.isLoading || !data) return ports.error ? <ErrorNotice error={ports.error} /> : <Loading />;

  return (
    <div className="stack">
      <div className="grid cols-3">
        <Stat label="Dışa açık port" value={formatNumber(data.ports)} foot={`${data.hosts} bilgisayarda`} />
        <Stat label="Riskli servis" value={formatNumber(data.risky)} foot="FTP, Telnet, RDP, VNC ve izleme listesindekiler" />
        <Stat label="Veri gönderen bilgisayar" value={formatNumber(data.hosts)} />
      </div>
      <Card title="Dinlenen Portlar" note="Yalnızca başka bilgisayarlardan bağlantı kabul eden portlar; geri döngü adresleri hariç" flush>
        {data.items.length === 0 ? (
          <Empty title="Dışa açık port yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Durum</th>
                  <th>Süreç</th>
                  <th>Bilgisayarlar</th>
                  <th className="right">Bilgisayar Sayısı</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => (
                  <tr key={`${item.protocol}-${item.port}`}>
                    <td className="mono">
                      {item.port} <span className="muted">/ {item.protocol}</span>
                    </td>
                    <td>
                      <span className="badge">
                        <span className={`dot ${item.risky ? "critical" : "info"}`} />
                        {item.risky ? "Riskli" : "Olağan"}
                      </span>
                    </td>
                    <td className="truncate" style={{ maxWidth: 260 }}>{item.processes.join(", ") || "-"}</td>
                    <td>
                      {item.hosts.slice(0, 5).map((host, index) => (
                        <span key={host.host_id}>
                          {index > 0 && ", "}
                          <HostLink id={host.host_id} name={host.hostname} />
                        </span>
                      ))}
                      {item.host_count > 5 && <span className="muted"> +{item.host_count - 5}</span>}
                    </td>
                    <td className="right num">{item.host_count}</td>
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

function ProgramsTab() {
  const [text, setText] = useState("");
  const programs = useQuery({
    queryKey: ["fleet", "processes"],
    queryFn: () => api.get<ProcessInventory>("/fleet/processes"),
    refetchInterval: 15_000,
  });
  const data = programs.data;
  const rows = useMemo(() => {
    const needle = text.trim().toLowerCase();
    return (data?.items ?? []).filter((item) => !needle || `${item.name} ${item.paths.join(" ")}`.toLowerCase().includes(needle));
  }, [data, text]);
  if (programs.isLoading || !data) return programs.error ? <ErrorNotice error={programs.error} /> : <Loading />;

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Farklı program" value={formatNumber(data.programs)} foot={`${data.hosts} bilgisayarda`} />
        <Stat label="Tek bilgisayarda görülen" value={formatNumber(data.rare)} foot={data.hosts < 3 ? "En az 3 bilgisayar gerekir" : "Nadir programlar"} />
        <Stat label="İzleme listesinde" value={formatNumber(data.flagged)} foot="Şüpheli süreç adlarıyla eşleşen" />
        <Stat label="Veri gönderen bilgisayar" value={formatNumber(data.hosts)} />
      </div>
      <section className="card">
        <div className="toolbar">
          <div className="search">
            <Search size={15} />
            <input className="input" placeholder="Program adı veya yolu" value={text} onChange={(event) => setText(event.target.value)} aria-label="Program ara" />
          </div>
          <span className="toolbar-spacer" />
          <span className="card-note">Ajanlar kaynak tüketimine göre öndeki süreçleri bildirir; liste bunlardan oluşur</span>
        </div>
        {rows.length === 0 ? (
          <Empty title="Program yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Program</th>
                  <th>Durum</th>
                  <th>Bilgisayarlar</th>
                  <th>Kullanıcı</th>
                  <th className="right">Bilgisayar</th>
                  <th className="right">Örnek</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((item) => (
                  <tr key={item.name.toLowerCase()}>
                    <td style={{ maxWidth: 420 }}>
                      <div className="cell-title truncate">{item.name}</div>
                      <div className="cell-sub mono truncate" title={item.paths.join("\n")}>
                        {item.paths[0] ?? "-"}
                      </div>
                    </td>
                    <td>
                      {item.flagged ? (
                        <span className="badge">
                          <span className="dot critical" />
                          İzleme listesinde
                        </span>
                      ) : item.rare ? (
                        <span className="badge">
                          <span className="dot medium" />
                          Nadir
                        </span>
                      ) : (
                        <span className="muted">Yaygın</span>
                      )}
                    </td>
                    <td>
                      {item.hosts.slice(0, 3).map((host, index) => (
                        <span key={host.host_id}>
                          {index > 0 && ", "}
                          <HostLink id={host.host_id} name={host.hostname} />
                        </span>
                      ))}
                      {item.host_count > 3 && <span className="muted"> +{item.host_count - 3}</span>}
                    </td>
                    <td className="truncate" style={{ maxWidth: 180 }}>{item.users.join(", ") || "-"}</td>
                    <td className="right num">{item.host_count}</td>
                    <td className="right num">{item.instances}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

export function HuntPage() {
  const [tab, setTab] = useState<Tab>("search");
  return (
    <>
      <PageHeader
        title="Tehdit Avı"
        subtitle="Tüm bilgisayarların ajanlardan gelen güncel verisinde arama, ortak bağlantılar, açık portlar ve süreç envanteri"
      />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "search" && <SearchTab />}
      {tab === "network" && <NetworkTab />}
      {tab === "ports" && <PortsTab />}
      {tab === "programs" && <ProgramsTab />}
    </>
  );
}
