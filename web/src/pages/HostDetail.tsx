import { HostDriftPanel } from "../components/HostDrift";
import { HostProcessHistory } from "../components/HostProcessHistory";
import { HostDiagnostics } from "../components/HostDiagnostics";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, FileText, Pencil, Search, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { AlertsPanel } from "../components/AlertsPanel";
import { TimeChart, type ChartPoint } from "../components/Chart";
import { HostAssetCard } from "../components/Estate";
import { EventsPanel } from "../components/EventsPanel";
import { HostSoftware, Share } from "../components/Governance";
import { HostAccounts } from "../components/HostAccounts";
import { HostAgentStatus } from "../components/HostAgentStatus";
import { MaintenanceActions, MaintenanceBadge } from "../components/HostMaintenance";
import { HostTimelinePanel } from "../components/HostTimeline";
import { AgentTrust, HostNotes, UsualDay } from "../components/Team";
import {
  Card,
  Drawer,
  Empty,
  ErrorNotice,
  HostStatus,
  Loading,
  Meter,
  PageHeader,
  RiskBadge,
  Segmented,
  SeverityBadge,
  Stat,
  StateBadge,
} from "../components/ui";
import {
  api,
  type Connection,
  type HostDetail,
  type ListeningSocket,
  type MetricPoint,
  type ProcessRow,
  type RiskBreakdown,
  type Posture,
  type SecurityAudit,
  type Snapshot,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  formatBytes,
  formatDate,
  formatDateTime,
  formatNumber,
  formatPercent,
  formatRate,
  formatRelative,
  formatUptime,
} from "../lib/format";

type Tab = "performance" | "processes" | "history" | "network" | "security" | "drift" | "alerts" | "timeline" | "events" | "software" | "notes";

const TABS: { value: Tab; label: string }[] = [
  { value: "performance", label: "Performans" },
  { value: "processes", label: "Süreçler" },
  { value: "history", label: "Süreç Geçmişi" },
  { value: "network", label: "Ağ Bağlantıları" },
  { value: "security", label: "Güvenlik Denetimi" },
  { value: "drift", label: "Sapma ve Oturumlar" },
  { value: "software", label: "Yazılımlar" },
  { value: "alerts", label: "Uyarılar" },
  { value: "timeline", label: "Zaman Çizelgesi" },
  { value: "events", label: "Olay Kayıtları" },
  { value: "notes", label: "Günlük" },
];

const RANGES = [
  { value: 15, label: "15 dk" },
  { value: 60, label: "1 sa" },
  { value: 360, label: "6 sa" },
  { value: 1440, label: "24 sa" },
  { value: 10080, label: "7 gün" },
];

const one = (key: string, label: string) => [{ key, label, color: "var(--series-1)" }];
const pair = (a: [string, string], b: [string, string]) => [
  { key: a[0], label: a[1], color: "var(--series-1)" },
  { key: b[0], label: b[1], color: "var(--series-2)" },
];

function PerformanceTab({ host }: { host: HostDetail }) {
  const [minutes, setMinutes] = useState(60);
  const metrics = useQuery({
    queryKey: ["host", host.id, "metrics", minutes],
    queryFn: () => api.get<{ points: MetricPoint[] }>(`/hosts/${host.id}/metrics?minutes=${minutes}`),
    refetchInterval: 15_000,
  });
  const points = useMemo<ChartPoint[]>(
    () =>
      (metrics.data?.points ?? []).map(({ t, ...rest }) => ({ ...rest, t: new Date(t).getTime() }) as ChartPoint),
    [metrics.data],
  );
  const current = host.metrics;
  const hasTemperature = points.some((point) => point.temperature !== null);

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat
          label="İşlemci"
          value={formatPercent(current?.cpu_percent)}
          foot={`${host.cpu_cores} mantıksal çekirdek${current?.cpu_freq_mhz ? `, ${formatNumber(current.cpu_freq_mhz)} MHz` : ""}`}
        />
        <Stat
          label="Bellek"
          value={formatPercent(current?.mem_percent)}
          foot={current ? `${formatBytes(current.mem_used)} / ${formatBytes(current.mem_total)}` : "-"}
        />
        <Stat
          label="Ağ Trafiği"
          value={formatRate(current?.net_recv_rate)}
          foot={`Giden ${formatRate(current?.net_sent_rate)}`}
        />
        <Stat
          label="Sıcaklık"
          value={current?.temperature_c != null ? formatNumber(current.temperature_c) : "-"}
          unit={current?.temperature_c != null ? "°C" : undefined}
          foot={current?.temperature_c != null ? "En yüksek sensör değeri" : "Sensör verisi alınamıyor"}
        />
      </div>

      <div className="row-between no-print">
        <span className="muted">Geçmiş veriler</span>
        <Segmented value={minutes} onChange={setMinutes} options={RANGES} />
      </div>
      <ErrorNotice error={metrics.error} />
      {metrics.data && <HostDiagnostics points={metrics.data.points} minutes={minutes} />}

      <div className="grid cols-2">
        <Card title="İşlemci Kullanımı">
          <TimeChart points={points} series={one("cpu", "İşlemci")} format={(v) => formatPercent(v)} max={100} area />
        </Card>
        <Card title="Bellek Kullanımı">
          <TimeChart
            points={points}
            series={pair(["mem", "Bellek"], ["swap", "Takas alanı"])}
            format={(v) => formatPercent(v)}
            max={100}
          />
        </Card>
        <Card title="Ağ Trafiği">
          <TimeChart
            points={points}
            series={pair(["net_recv_rate", "Gelen"], ["net_sent_rate", "Giden"])}
            format={(v) => formatRate(v)}
            bytes
          />
        </Card>
        <Card title="Disk Etkinliği">
          <TimeChart
            points={points}
            series={pair(["disk_read_rate", "Okuma"], ["disk_write_rate", "Yazma"])}
            format={(v) => formatRate(v)}
            bytes
          />
        </Card>
        {hasTemperature && (
          <Card title="Sıcaklık">
            <TimeChart points={points} series={one("temperature", "Sıcaklık")} format={(v) => `${formatNumber(v)} °C`} />
          </Card>
        )}
        <Card title="Süreç ve Bağlantı Sayısı">
          <TimeChart
            points={points}
            series={pair(["process_count", "Süreç"], ["connection_count", "Bağlantı"])}
            format={(v) => formatNumber(v)}
          />
        </Card>
      </div>

      <UsualDay hostId={host.id} />

      <div className="grid cols-2">
        <Card title="Disk Birimleri" flush>
          {!current?.disks?.length ? (
            <Empty title="Disk bilgisi yok" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Birim</th>
                  <th>Dosya Sistemi</th>
                  <th className="right">Kapasite</th>
                  <th>Doluluk</th>
                </tr>
              </thead>
              <tbody>
                {current.disks.map((disk) => (
                  <tr key={disk.mount}>
                    <td className="mono">{disk.mount}</td>
                    <td>{disk.fstype}</td>
                    <td className="right num">{formatBytes(disk.total)}</td>
                    <td>
                      <Meter value={disk.percent} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Çekirdek Bazında İşlemci Kullanımı">
          {current?.cpu_per_core?.length ? (
            <div className="cores">
              {current.cpu_per_core.map((value, index) => (
                <div key={index} className="core" title={`Çekirdek ${index + 1}: ${formatPercent(value)}`}>
                  <i style={{ height: `${value}%` }} />
                </div>
              ))}
            </div>
          ) : (
            <div className="muted">Veri bekleniyor.</div>
          )}
          {current?.gpu && (
            <dl className="dl" style={{ marginTop: 18 }}>
              <dt>Ekran kartı</dt>
              <dd>{current.gpu.name}</dd>
              {current.gpu.util_percent != null && (
                <>
                  <dt>GPU kullanımı</dt>
                  <dd className="num">{formatPercent(current.gpu.util_percent)}</dd>
                </>
              )}
              {current.gpu.temperature_c != null && (
                <>
                  <dt>GPU sıcaklığı</dt>
                  <dd className="num">{formatNumber(current.gpu.temperature_c)} °C</dd>
                </>
              )}
            </dl>
          )}
        </Card>
      </div>
    </div>
  );
}

type SortKey = "cpu" | "mem" | "name" | "pid";

function ProcessesTab({ hostId }: { hostId: string }) {
  const [text, setText] = useState("");
  const [sort, setSort] = useState<SortKey>("cpu");
  const [tree, setTree] = useState(false);
  const snapshot = useQuery({
    queryKey: ["host", hostId, "processes"],
    queryFn: () => api.get<Snapshot<ProcessRow[]>>(`/hosts/${hostId}/processes`),
    refetchInterval: 15_000,
  });

  const rows = useMemo(() => {
    const needle = text.trim().toLowerCase();
    const filtered = (snapshot.data?.data ?? []).filter(
      (row) => !needle || `${row.name} ${row.user} ${row.exe} ${row.pid}`.toLowerCase().includes(needle),
    );
    return filtered.sort((a, b) =>
      sort === "name" ? a.name.localeCompare(b.name, "tr") : sort === "pid" ? a.pid - b.pid : b[sort] - a[sort],
    );
  }, [snapshot.data, text, sort]);

  // In tree order a process is followed by the processes it started, each one level deeper. A process
  // whose parent is not among the reported ones starts a tree of its own.
  const ordered = useMemo(() => {
    if (!tree) return rows.map((row) => ({ row, depth: 0 }));
    const pids = new Set(rows.map((row) => row.pid));
    const children = new Map<number, ProcessRow[]>();
    const roots: ProcessRow[] = [];
    for (const row of rows) {
      if (row.ppid !== null && row.ppid !== row.pid && pids.has(row.ppid)) {
        children.set(row.ppid, [...(children.get(row.ppid) ?? []), row]);
      } else {
        roots.push(row);
      }
    }
    const result: { row: ProcessRow; depth: number }[] = [];
    const seen = new Set<number>();
    const visit = (row: ProcessRow, depth: number) => {
      if (seen.has(row.pid)) return;
      seen.add(row.pid);
      result.push({ row, depth });
      for (const child of children.get(row.pid) ?? []) visit(child, depth + 1);
    };
    for (const root of roots) visit(root, 0);
    // A cycle in the reported parents would leave its members unvisited.
    for (const row of rows) visit(row, 0);
    return result;
  }, [rows, tree]);

  const header = (key: SortKey, label: string, right = false) => (
    <th className={`sortable ${right ? "right" : ""}`} onClick={() => setSort(key)} aria-sort={sort === key ? "descending" : "none"}>
      {label}
      {sort === key && <ChevronDown size={12} style={{ marginLeft: 4, verticalAlign: "middle" }} />}
    </th>
  );

  if (snapshot.isLoading) return <Loading />;
  return (
    <section className="card">
      <div className="toolbar">
        <div className="search">
          <Search size={15} />
          <input
            className="input"
            placeholder="Süreç adı, kullanıcı veya PID"
            value={text}
            onChange={(event) => setText(event.target.value)}
            aria-label="Süreç ara"
          />
        </div>
        <Segmented
          value={tree ? "tree" : "list"}
          onChange={(value) => setTree(value === "tree")}
          options={[
            { value: "list", label: "Liste" },
            { value: "tree", label: "Süreç ağacı" },
          ]}
        />
        <span className="toolbar-spacer" />
        <span className="card-note">
          Kaynak tüketimine göre ilk {snapshot.data?.data?.length ?? 0} süreç, {formatRelative(snapshot.data?.ts)} güncellendi
        </span>
      </div>
      {rows.length === 0 ? (
        <Empty title="Süreç verisi yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {header("name", "Süreç")}
                {header("pid", "PID", true)}
                <th>Kullanıcı</th>
                {header("cpu", "İşlemci")}
                {header("mem", "Bellek")}
                <th className="right">Bellek (RSS)</th>
                <th className="right">İş Parçacığı</th>
                <th>Başlangıç</th>
              </tr>
            </thead>
            <tbody>
              {ordered.map(({ row, depth }) => (
                <tr key={row.pid}>
                  <td style={{ maxWidth: 380, paddingLeft: 12 + depth * 20 }}>
                    <div className="cell-title truncate">
                      {depth > 0 && <span className="tree-branch">└</span>}
                      {row.name}
                    </div>
                    <div className="cell-sub mono truncate" title={row.exe}>
                      {row.exe || "-"}
                    </div>
                  </td>
                  <td className="right mono">{row.pid}</td>
                  <td className="truncate" style={{ maxWidth: 160 }}>
                    {row.user || "-"}
                  </td>
                  <td>
                    <Meter value={row.cpu} digits={1} />
                  </td>
                  <td>
                    <Meter value={row.mem} digits={1} />
                  </td>
                  <td className="right num">{formatBytes(row.mem_bytes)}</td>
                  <td className="right num">{row.threads}</td>
                  <td className="num" style={{ whiteSpace: "nowrap" }}>
                    {row.started ? formatDateTime(row.started * 1000) : "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function NetworkTab({ hostId }: { hostId: string }) {
  const [text, setText] = useState("");
  const snapshot = useQuery({
    queryKey: ["host", hostId, "connections"],
    queryFn: () =>
      api.get<Snapshot<{ connections: Connection[]; listening: ListeningSocket[] }>>(`/hosts/${hostId}/connections`),
    refetchInterval: 15_000,
  });
  const needle = text.trim().toLowerCase();
  const connections = (snapshot.data?.data?.connections ?? []).filter(
    (row) => !needle || `${row.process} ${row.remote_ip} ${row.remote_port} ${row.local_port}`.toLowerCase().includes(needle),
  );
  const listening = snapshot.data?.data?.listening ?? [];

  if (snapshot.isLoading) return <Loading />;
  return (
    <div className="grid split">
      <section className="card">
        <div className="toolbar">
          <div className="search">
            <Search size={15} />
            <input
              className="input"
              placeholder="Süreç, adres veya port"
              value={text}
              onChange={(event) => setText(event.target.value)}
              aria-label="Bağlantı ara"
            />
          </div>
          <span className="toolbar-spacer" />
          <span className="card-note">
            {connections.length} etkin bağlantı, {formatRelative(snapshot.data?.ts)} güncellendi
          </span>
        </div>
        {connections.length === 0 ? (
          <Empty title="Etkin bağlantı yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Süreç</th>
                  <th>Protokol</th>
                  <th>Yerel</th>
                  <th>Uzak Adres</th>
                  <th>Durum</th>
                </tr>
              </thead>
              <tbody>
                {connections.map((row, index) => (
                  <tr key={index}>
                    <td>
                      <div className="cell-title">{row.process || "-"}</div>
                      <div className="cell-sub mono">PID {row.pid ?? "-"}</div>
                    </td>
                    <td>{row.protocol}</td>
                    <td className="mono">
                      {row.local_ip}:{row.local_port}
                    </td>
                    <td className="mono">
                      {row.remote_ip}:{row.remote_port}
                    </td>
                    <td>{row.status || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Card title="Dinlenen Portlar" note={`${listening.length} servis`} flush>
        {listening.length === 0 ? (
          <Empty title="Dinlenen port yok" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th className="right">Port</th>
                <th>Adres</th>
                <th>Süreç</th>
              </tr>
            </thead>
            <tbody>
              {listening.map((row, index) => (
                <tr key={index}>
                  <td className="right mono">
                    {row.port}/{row.protocol}
                  </td>
                  <td className="mono">{row.ip}</td>
                  <td>{row.process || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

const POSTURE_STATUS = { pass: "Uygun", fail: "Uygun değil", unknown: "Okunamadı" } as const;
const POSTURE_DOT = { pass: "good", fail: "critical", unknown: "info" } as const;

/** Hardening score of the host: the checks of the security baseline and their outcome. */
function PostureCard({ hostId }: { hostId: string }) {
  const posture = useQuery({
    queryKey: ["host", hostId, "posture"],
    queryFn: () => api.get<Posture>(`/hosts/${hostId}/posture`),
    refetchInterval: 60_000,
  });
  const data = posture.data;
  if (!data || data.score === null) return null;
  return (
    <Card
      title="Güvenlik Duruş Puanı"
      note="Okunabilen denetimlerin ağırlıklı başarı oranı. Okunamayan denetimler puanı etkilemez."
      actions={
        <span className="badge">
          <span className={`dot ${data.score >= 75 ? "good" : data.score >= 60 ? "medium" : "critical"}`} />
          {data.grade} · {data.score} / 100
        </span>
      }
    >
      <div className="posture">
        <div className="posture-score">
          <div className={`posture-grade grade-${data.grade}`}>{data.grade}</div>
          <Share value={data.score} />
          <div className="cell-sub">
            {data.passed} uygun · {data.failed} uygun değil · {data.unknown} okunamadı
          </div>
        </div>
        <ul className="posture-checks">
          {data.checks.map((check) => (
            <li key={check.key}>
              <span className={`dot ${POSTURE_DOT[check.status]}`} />
              <span className="posture-title">
                {check.title}
                {check.note && <span className="muted"> ({check.note})</span>}
              </span>
              <span className="muted">{POSTURE_STATUS[check.status]}</span>
              <span className="num muted">{check.weight} puan</span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function SecurityTab({ hostId }: { hostId: string }) {
  const snapshot = useQuery({
    queryKey: ["host", hostId, "security"],
    queryFn: () => api.get<Snapshot<SecurityAudit>>(`/hosts/${hostId}/security`),
    refetchInterval: 60_000,
  });
  if (snapshot.isLoading) return <Loading />;
  const audit = snapshot.data?.data;
  if (!audit) return <Empty title="Denetim verisi bekleniyor">Ajan ilk güvenlik denetimini tamamladığında sonuçlar burada görünür.</Empty>;

  const { firewall, antivirus, updates } = audit;
  const startup = audit.startup_items ?? [];

  return (
    <div className="stack">
      <div className="muted">Son denetim: {formatDateTime(snapshot.data?.ts)}</div>
      <PostureCard hostId={hostId} />
      <div className="grid cols-3">
        <Card title="Güvenlik Duvarı" actions={<StateBadge value={firewall?.enabled} on="Etkin" off="Devre dışı" />}>
          {firewall?.profiles?.length ? (
            <dl className="dl">
              {firewall.profiles.map((profile) => (
                <div key={profile.name} style={{ display: "contents" }}>
                  <dt>{profile.name} profili</dt>
                  <dd>{profile.enabled ? "Etkin" : "Devre dışı"}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="muted">Profil ayrıntısı bu işletim sisteminde sunulmuyor.</div>
          )}
        </Card>
        <Card title="Antivirüs Koruması" actions={<StateBadge value={antivirus?.enabled} on="Etkin" off="Devre dışı" />}>
          <dl className="dl">
            <dt>Ürün</dt>
            <dd>{antivirus?.name ?? "Tespit edilemedi"}</dd>
            <dt>Gerçek zamanlı koruma</dt>
            <dd>{antivirus?.realtime == null ? "Bilinmiyor" : antivirus.realtime ? "Etkin" : "Kapalı"}</dd>
            <dt>İmza yaşı</dt>
            <dd>{antivirus?.definitions_age_days == null ? "Bilinmiyor" : `${antivirus.definitions_age_days} gün`}</dd>
          </dl>
        </Card>
        <Card
          title="İşletim Sistemi Güncellemeleri"
          actions={
            <span className="badge num">
              {updates?.days_since == null ? "Bilinmiyor" : `${updates.days_since} gün önce`}
            </span>
          }
        >
          <dl className="dl">
            <dt>Son güncelleme</dt>
            <dd>{formatDate(updates?.last_installed)}</dd>
            <dt>Kullanıcı hesabı denetimi</dt>
            <dd>{audit.uac_enabled == null ? "Uygulanamaz" : audit.uac_enabled ? "Etkin" : "Devre dışı"}</dd>
          </dl>
        </Card>
      </div>

      <div className="grid cols-2">
        <Card title="Başlangıç Öğeleri" note={`${startup.length} kayıt`} flush>
          {startup.length === 0 ? (
            <Empty title="Başlangıç öğesi bulunmuyor" />
          ) : (
            <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Ad</th>
                    <th>Komut</th>
                  </tr>
                </thead>
                <tbody>
                  {startup.map((item, index) => (
                    <tr key={index}>
                      <td style={{ maxWidth: 220 }}>
                        <div className="cell-title truncate">{item.name}</div>
                        <div className="cell-sub truncate" title={item.location}>
                          {item.location}
                        </div>
                      </td>
                      <td style={{ maxWidth: 320 }}>
                        <div className="mono truncate" title={item.command}>
                          {item.command || "-"}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Son Yüklenen Güncellemeler" flush>
          {!updates?.recent?.length ? (
            <Empty title="Güncelleme geçmişi alınamadı" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Güncelleme</th>
                  <th>Sürüm / Kimlik</th>
                  <th>Tarih</th>
                </tr>
              </thead>
              <tbody>
                {updates.recent.map((item, index) => (
                  <tr key={index}>
                    <td>{item.description || "-"}</td>
                    <td className="mono">{item.id || "-"}</td>
                    <td className="num">{formatDate(item.installed_on)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}

function EditDrawer({ host, onClose }: { host: HostDetail; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [name, setName] = useState(host.display_name === host.hostname ? "" : host.display_name);
  const [description, setDescription] = useState(host.description);
  const save = useMutation({
    mutationFn: () => api.patch(`/hosts/${host.id}`, { display_name: name, description }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["host", host.id] });
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
      onClose();
    },
  });
  return (
    <Drawer
      title="Bilgisayar Bilgilerini Düzenle"
      subtitle={host.hostname}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" disabled={save.isPending} onClick={() => save.mutate()}>
            Kaydet
          </button>
        </>
      }
    >
      <div className="stack">
        <ErrorNotice error={save.error} />
        <label className="field">
          <span className="field-label">Görünen ad</span>
          <input className="input" value={name} placeholder={host.hostname} onChange={(e) => setName(e.target.value)} />
          <span className="field-hint">Boş bırakılırsa bilgisayarın ağ adı kullanılır.</span>
        </label>
        <label className="field">
          <span className="field-label">Açıklama</span>
          <textarea
            className="input"
            rows={3}
            value={description}
            placeholder="Konum, sorumlu birim veya kullanım amacı"
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
      </div>
    </Drawer>
  );
}

function RiskCard({ hostId, score }: { hostId: string; score: number }) {
  const risk = useQuery({
    queryKey: ["host", hostId, "risk", score],
    queryFn: () => api.get<RiskBreakdown>(`/hosts/${hostId}/risk`),
  });
  if (!risk.data || risk.data.items.length === 0) return null;
  const { items, uncapped, capped, weights } = risk.data;
  return (
    <Card
      title={`Risk Puanı Dökümü: ${risk.data.score} / 100`}
      note={`Puan, etkin uyarıların önem ağırlıklarının toplamıdır (kritik ${weights.critical}, yüksek ${weights.high}, orta ${weights.medium}, düşük ${weights.low}) ve 100 ile sınırlanır.`}
      flush
    >
      <table className="table">
        <thead>
          <tr>
            <th>Uyarı</th>
            <th>Önem</th>
            <th className="right">Katkı</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.alert_id}>
              <td>
                <div className="cell-title">{item.title}</div>
                <div className="cell-sub mono">{item.rule_key}</div>
              </td>
              <td>
                <SeverityBadge severity={item.severity} />
              </td>
              <td className="right num">{item.weight}</td>
            </tr>
          ))}
          <tr>
            <td className="cell-title">Toplam</td>
            <td>{capped ? "100 ile sınırlandı" : ""}</td>
            <td className="right num">{uncapped}</td>
          </tr>
        </tbody>
      </table>
    </Card>
  );
}

export function HostDetailPage() {
  const { hostId = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { isAdmin } = useAuth();
  // Other pages link straight to a tab with ?tab=.
  const location = useLocation();
  const linked = TABS.find((item) => item.value === new URLSearchParams(location.search).get("tab"))?.value;
  const [tab, setTab] = useState<Tab>(linked ?? "performance");
  // Every navigation has its own key, so a link to the tab of the open address works again.
  useEffect(() => {
    if (linked) setTab(linked);
  }, [location.key, linked]);
  const [editing, setEditing] = useState(false);

  const host = useQuery({
    queryKey: ["host", hostId],
    queryFn: () => api.get<HostDetail>(`/hosts/${hostId}`),
    refetchInterval: 15_000,
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/hosts/${hostId}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
      navigate("/hosts");
    },
  });

  if (host.isLoading) return <Loading />;
  if (!host.data) return <ErrorNotice error={host.error} />;
  const data = host.data;

  const confirmRemove = () => {
    const message = `${data.display_name} kaydı, bu bilgisayara ait tüm ölçüm, olay ve uyarı verileriyle birlikte kalıcı olarak silinecek. Devam edilsin mi?`;
    if (window.confirm(message)) remove.mutate();
  };

  return (
    <>
      <PageHeader
        breadcrumb={
          <>
            <Link to="/hosts">Bilgisayarlar</Link>
            <ChevronRight size={13} />
            <span>{data.display_name}</span>
          </>
        }
        title={data.display_name}
        subtitle={
          <span className="row" style={{ flexWrap: "wrap", marginTop: 6 }}>
            <HostStatus status={data.status} />
            <RiskBadge score={data.risk_score} />
            <MaintenanceBadge host={data} />
            <span>{data.description || `Son veri ${formatRelative(data.last_seen).toLocaleLowerCase("tr-TR")}`}</span>
          </span>
        }
        actions={
          <>
            <Link className="btn" to={`/hosts/${hostId}/report`}>
              <FileText size={14} /> Rapor
            </Link>
            {isAdmin && (
              <>
                <MaintenanceActions host={data} />
                <AgentTrust hostId={hostId} name={data.display_name} />
                <button className="btn" onClick={() => setEditing(true)}>
                  <Pencil size={14} /> Düzenle
                </button>
                <button className="btn danger" onClick={confirmRemove} disabled={remove.isPending}>
                  <Trash2 size={14} /> Kaydı Sil
                </button>
              </>
            )}
          </>
        }
      />
      <ErrorNotice error={remove.error} />

      <Card className="no-print">
        <dl className="dl" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, max-content) minmax(180px, 1fr))" }}>
          <dt>Ağ adı</dt>
          <dd className="mono">{data.hostname}</dd>
          <dt>IP adresi</dt>
          <dd className="mono">{data.ip_address || "-"}</dd>
          <dt>İşletim sistemi</dt>
          <dd>
            {data.os_name} {data.os_version}
          </dd>
          <dt>Mimari</dt>
          <dd>{data.arch || "-"}</dd>
          <dt>İşlemci</dt>
          <dd>{data.cpu_model || "-"}</dd>
          <dt>Toplam bellek</dt>
          <dd className="num">{formatBytes(data.memory_total)}</dd>
          <dt>Çalışma süresi</dt>
          <dd className="num">{formatUptime(data.metrics?.uptime_seconds)}</dd>
          <dt>Ajan sürümü</dt>
          <dd className="mono">{data.agent_version || "-"}</dd>
          <dt>Kayıt tarihi</dt>
          <dd className="num">{formatDateTime(data.enrolled_at)}</dd>
          <dt>Son veri</dt>
          <dd className="num">{formatDateTime(data.last_seen)}</dd>
          {data.maintenance_until && (
            <>
              <dt>Bakım gerekçesi</dt>
              <dd>
                {data.maintenance_reason || "Belirtilmedi"} ({data.maintenance_by})
              </dd>
            </>
          )}
        </dl>
      </Card>
      <HostAssetCard hostId={hostId} name={data.display_name} />
      <HostAgentStatus hostId={hostId} />

      <div className="tabs no-print" role="tablist" style={{ marginTop: 16 }}>
        {TABS.map((item) => (
          <button
            key={item.value}
            role="tab"
            aria-selected={tab === item.value}
            className={`tab ${tab === item.value ? "active" : ""}`}
            onClick={() => setTab(item.value)}
          >
            {item.label}
            {item.value === "alerts" && data.open_alerts > 0 ? ` (${data.open_alerts})` : ""}
          </button>
        ))}
      </div>

      {tab === "performance" && <PerformanceTab host={data} />}
      {tab === "processes" && <ProcessesTab hostId={hostId} />}
      {tab === "history" && <HostProcessHistory hostId={hostId} />}
      {tab === "drift" && <HostDriftPanel hostId={hostId} />}
      {tab === "network" && <NetworkTab hostId={hostId} />}
      {tab === "security" && (
        <div className="stack">
          <SecurityTab hostId={hostId} />
          <HostAccounts hostId={hostId} />
        </div>
      )}
      {tab === "software" && <HostSoftware hostId={hostId} hostname={data.hostname} />}
      {tab === "alerts" && (
        <div className="stack">
          <RiskCard hostId={hostId} score={data.risk_score} />
          <AlertsPanel hostId={hostId} />
        </div>
      )}
      {tab === "timeline" && <HostTimelinePanel hostId={hostId} />}
      {tab === "events" && <EventsPanel hostId={hostId} />}
      {tab === "notes" && <HostNotes hostId={hostId} />}

      {editing && <EditDrawer host={data} onClose={() => setEditing(false)} />}
    </>
  );
}
